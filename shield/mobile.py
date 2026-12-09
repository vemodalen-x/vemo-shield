"""Inspect mobile release artifacts for assets that should stay off-device."""

from __future__ import annotations

import argparse
import codecs
from dataclasses import asdict, dataclass, field
import fnmatch
import hashlib
import io
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from typing import BinaryIO
import unicodedata
import zipfile
import zlib

from . import __version__


MIB = 1024 * 1024
DEFAULT_MEMBER_BYTES = 32 * MIB
DEFAULT_TOTAL_BYTES = 128 * MIB
DEFAULT_NESTED_DEPTH = 1
DEFAULT_NESTED_BYTES = 8 * MIB
MAX_NESTED_DEPTH = 8
MAX_ENTRIES = 100_000
STREAM_CHUNK_BYTES = 64 * 1024
MODEL_HEADER_BYTES = 64 * 1024 + 8
# Retain a complete supported marker plus its left word-boundary context.
MARKER_CONTEXT_BYTES = 512
MODEL_EXTENSIONS = {".onnx", ".tflite", ".gguf", ".safetensors", ".mlmodel", ".ort", ".pt", ".pth"}
MODEL_DIRECTORIES = (".mlmodelc", ".mlpackage")
ARCHIVE_EXTENSIONS = {".zip", ".jar", ".aar", ".apk", ".aab", ".ipa", ".7z", ".tar", ".gz", ".rar"}
ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06")
ARCHIVE_SIGNATURES = ZIP_SIGNATURES + (b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")
NESTED_SEPARATOR = "!/"
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9]{1,32} ){0,8}PRIVATE KEY-----")
CREDENTIAL = re.compile(
    rb"(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token)"
    rb"[\"']?\s{0,16}[:=]\s{0,16}[\"']?[A-Za-z0-9_./+=-]{16}"
)
IPA_MANIFEST = re.compile(r"Payload/[^/]+\.app/Info\.plist\Z")
PACKAGE_READ_ERRORS = (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zipfile.BadZipFile,
                       struct.error, zlib.error, OverflowError)


@dataclass(frozen=True)
class Finding:
    code: str
    member: str
    detail: str


@dataclass(frozen=True)
class ScanLimits:
    max_member_bytes: int = DEFAULT_MEMBER_BYTES
    max_total_bytes: int = DEFAULT_TOTAL_BYTES
    max_nested_depth: int = DEFAULT_NESTED_DEPTH
    max_nested_bytes: int = DEFAULT_NESTED_BYTES

    def __post_init__(self) -> None:
        """Validate shared CLI and release policy budgets before reading an artifact."""
        budgets = (self.max_member_bytes, self.max_total_bytes, self.max_nested_bytes)
        if any(type(limit) is not int or limit < 1 for limit in budgets):
            raise ValueError("Scan byte budgets must be positive integers")
        if type(self.max_nested_depth) is not int or not 0 <= self.max_nested_depth <= MAX_NESTED_DEPTH:
            raise ValueError(f"Nested ZIP depth must be an integer from 0 to {MAX_NESTED_DEPTH}")


@dataclass
class Coverage:
    files: int = 0
    fully_read: int = 0
    partially_read: int = 0
    skipped: int = 0
    bytes_read: int = 0
    bytes_budgeted: int = 0
    nested_archives: int = 0
    nested_archives_scanned: int = 0
    inventory_entries: int = 0

    @property
    def complete(self) -> bool:
        """Indicate full member-byte coverage without uninspected nested archives."""
        return not (self.partially_read or self.skipped or self.nested_archives)


@dataclass
class Report:
    format: str
    sha256: str
    findings: list[Finding] = field(default_factory=list)
    coverage: Coverage = field(default_factory=Coverage)
    model_digests: dict[str, str] = field(default_factory=dict, repr=False)

    def add(self, code: str, member: str, detail: str) -> None:
        """Record a finding with a fixed description and no matched value."""
        self.findings.append(Finding(code, member, detail))

    def payload(self) -> dict:
        """Preserve the public scanner report shape for both CLI entry points."""
        return {
            "format": self.format,
            "sha256": self.sha256,
            "findings": [asdict(finding) for finding in self.findings],
            "coverage": {**asdict(self.coverage), "complete": self.coverage.complete},
        }


@dataclass(frozen=True)
class MemberContent:
    prefix: bytes = b""
    bytes_read: int = 0
    sha256: str | None = None
    private_key: bool = False
    credential: bool = False
    zip_data: io.BytesIO | None = None


def package_format(path: Path, names: set[str]) -> str:
    """Recognize the container layout required by the supplied extension."""
    suffix = path.suffix.lower()
    if suffix == ".apk" and "AndroidManifest.xml" in names:
        return "APK"
    if suffix == ".aab" and {"BundleConfig.pb", "base/manifest/AndroidManifest.xml"} <= names:
        return "AAB"
    if suffix == ".ipa" and sum(IPA_MANIFEST.fullmatch(name) is not None for name in names) == 1:
        return "IPA"
    raise ValueError("Expected an APK, AAB or IPA with its platform's package layout")


def package_digest(stream: BinaryIO) -> str:
    """Hash the same stream used for inspection and rewind it for ZIP parsing."""
    digest = hashlib.sha256()
    for block in iter(lambda: stream.read(MIB), b""):
        digest.update(block)
    stream.seek(0)
    return digest.hexdigest()


def is_safetensors(data: bytes) -> bool:
    """Recognize a bounded SafeTensors JSON header and plausible tensor entries."""
    header_size = int.from_bytes(data[:8], "little")
    if not 2 <= header_size <= min(64 * 1024, len(data) - 8) or data[8:9] != b"{":
        return False
    try:
        metadata = json.loads(data[8:8 + header_size])
    except (ValueError, RecursionError):
        return False
    return isinstance(metadata, dict) and any(
        name != "__metadata__" and isinstance(tensor, dict)
        and {"dtype", "shape", "data_offsets"} <= tensor.keys()
        for name, tensor in metadata.items()
    )


def read_member(source: BinaryIO, budget: int, capture_zip: bool) -> MemberContent:
    """Scan bounded chunks, keeping just the model header, marker context and optional nested ZIP."""
    if budget == 0:
        if source.read(1):
            raise ValueError("Unexpected data in an empty member")
        return MemberContent(sha256=hashlib.sha256().hexdigest())
    prefix = source.read(min(budget, MODEL_HEADER_BYTES))
    zip_data = io.BytesIO() if capture_zip and prefix.startswith(ZIP_SIGNATURES) else None
    decoder = codecs.getincrementaldecoder("utf-16")(errors="ignore") if prefix.startswith((b"\xff\xfe", b"\xfe\xff")) else None
    digest = hashlib.sha256()
    observed = 0
    private_key = credential = previous_bytes_discarded = False
    tail = raw_tail = b""
    block = prefix
    while block:
        observed += len(block)
        digest.update(block)
        if zip_data is not None:
            zip_data.write(block)
        if not (private_key and credential):
            # A BOM can also prefix binary data. Keep scanning its unmodified bytes.
            if decoder:
                raw = raw_tail + block
                offset = int(observed - len(raw) > 0)
                private_key = private_key or bool(PRIVATE_KEY.search(raw, offset))
                credential = credential or bool(CREDENTIAL.search(raw, offset))
                raw_tail = raw[-MARKER_CONTEXT_BYTES:]
            searchable = decoder.decode(block, final=observed == budget).encode("utf-8") if decoder else block
            window = tail + searchable
            start = int(previous_bytes_discarded)
            private_key = private_key or bool(PRIVATE_KEY.search(window, start))
            credential = credential or bool(CREDENTIAL.search(window, start))
            previous_bytes_discarded = previous_bytes_discarded or len(window) > MARKER_CONTEXT_BYTES
            tail = window[-MARKER_CONTEXT_BYTES:]
        block = source.read(min(STREAM_CHUNK_BYTES, budget - observed))
    return MemberContent(prefix, observed, digest.hexdigest(), private_key, credential, zip_data)


def inspect_member(report: Report, member: str, data: MemberContent, denied_paths: tuple[str, ...],
                   *, fully_read: bool = False) -> None:
    """Classify visible model, credential and debug material without printing its bytes."""
    normalized = member.casefold()
    parts = normalized.split("/")
    basename = parts[-1]
    suffix = Path(basename).suffix
    for pattern in denied_paths:
        if fnmatch.fnmatchcase(normalized, pattern):
            report.add("denied-path", member, "Member matches a release policy path")
            break

    if (suffix in MODEL_EXTENSIONS or any(p.endswith(MODEL_DIRECTORIES) for p in parts)
            or data.prefix.startswith(b"GGUF") or data.prefix[4:8] == b"TFL3" or is_safetensors(data.prefix)):
        report.add("model-asset", member, "Model path or file signature")
        if fully_read and data.sha256 is not None:
            report.model_digests[member] = data.sha256
    if basename == "mapping.txt" or basename.endswith(".js.map") or suffix in {".pdb", ".dbg"} or any(
            p.endswith(".dsym") for p in parts):
        report.add("debug-artifact", member, "Debug symbols, source map or obfuscation mapping")
    if suffix in {".p12", ".pfx", ".jks", ".keystore"}:
        report.add("signing-material", member, "Possible private signing store")
    if data.private_key:
        report.add("private-key", member, "PEM private-key marker")
    if data.credential:
        report.add("embedded-credential", member, "Credential field with an inline value")


def safe_member_name(member: str) -> bool:
    """Reject ambiguous separators, control characters and traversal-like names."""
    parts = member.removesuffix("/").split("/")
    return (all(p not in {"", ".", ".."} for p in parts)
            and NESTED_SEPARATOR not in member and not re.search(r"[\\:\x00-\x1f\x7f]", member))


def audit(path: Path, *, max_member_bytes: int = DEFAULT_MEMBER_BYTES, max_total_bytes: int = DEFAULT_TOTAL_BYTES,
          max_nested_depth: int = DEFAULT_NESTED_DEPTH, max_nested_bytes: int = DEFAULT_NESTED_BYTES,
          denied_paths: tuple[str, ...] = ()) -> Report:
    """Stream package members and bounded nested ZIPs under a shared decompression budget."""
    limits = ScanLimits(max_member_bytes, max_total_bytes, max_nested_depth, max_nested_bytes)
    if path.suffix.lower() not in {".apk", ".aab", ".ipa"}:
        raise ValueError("Expected an APK, AAB or IPA file")
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        report = audit_stream(path, stream, limits, denied_paths)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError("Package changed during inspection")
    return report


def audit_stream(path: Path, stream: BinaryIO, limits: ScanLimits, denied_paths: tuple[str, ...]) -> Report:
    """Scan an open file, including uncommitted age plaintext, without exposing a pathname."""
    stream.seek(0)
    patterns = tuple(pattern.casefold() for pattern in denied_paths)
    sha256 = package_digest(stream)
    with zipfile.ZipFile(stream) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError(f"Package exceeds the {MAX_ENTRIES:,}-member inventory limit")
        names = {item.orig_filename for item in entries if not item.is_dir()}
        report = Report(package_format(path, names), sha256)
        scan_entries(archive, report, limits, patterns, prefix="", depth=0)
    stream.seek(0)
    return report


def scan_entries(archive: zipfile.ZipFile, report: Report, limits: ScanLimits, patterns: tuple[str, ...],
                 *, prefix: str, depth: int) -> None:
    """Audit the entries already admitted to the shared inventory budget."""
    entries = archive.infolist()
    report.coverage.inventory_entries += len(entries)
    seen = set()
    for entry in entries:
        name = entry.orig_filename
        member = prefix + name
        unsafe = not safe_member_name(name) or stat.S_ISLNK(entry.external_attr >> 16)
        if entry.is_dir() and entry.file_size:
            unsafe = True
        if entry.is_dir() and not unsafe:
            continue
        report.coverage.files += 1
        if unsafe:
            report.add("unsafe-member", member, "Ambiguous path, nonempty directory or symbolic link")
            report.coverage.skipped += 1
            continue
        identity = unicodedata.normalize("NFC", name.casefold())
        if identity in seen:
            report.add("duplicate-member", member, "Duplicate or case-colliding member")
            report.coverage.skipped += 1
            continue
        seen.add(identity)
        scan_member(archive, entry, member, report, limits, patterns, depth)


def scan_nested(member: str, entry: zipfile.ZipInfo, data: MemberContent, report: Report, limits: ScanLimits,
                patterns: tuple[str, ...], depth: int) -> None:
    """Inventory a complete nested ZIP in memory or report the reason it could not be inspected."""
    if not data.prefix.startswith(ZIP_SIGNATURES):
        reason = "Nested archive format is unsupported or its ZIP header was unavailable"
    elif depth >= limits.max_nested_depth:
        reason = f"Nested ZIP depth exceeds the configured limit of {limits.max_nested_depth}"
    elif entry.file_size > limits.max_nested_bytes:
        reason = f"Nested ZIP exceeds the configured size limit of {limits.max_nested_bytes} bytes"
    elif data.zip_data is None or data.bytes_read != entry.file_size:
        reason = "Nested ZIP was not fully read within the member or total byte budget"
    else:
        try:
            nested = zipfile.ZipFile(data.zip_data)
        except PACKAGE_READ_ERRORS:
            reason = "Nested ZIP could not be opened"
        else:
            with nested:
                if report.coverage.inventory_entries + len(nested.infolist()) <= MAX_ENTRIES:
                    report.coverage.nested_archives_scanned += 1
                    scan_entries(nested, report, limits, patterns, prefix=member + NESTED_SEPARATOR, depth=depth + 1)
                    return
            reason = f"Nested ZIP exceeds the shared {MAX_ENTRIES:,}-entry inventory limit"
    report.coverage.nested_archives += 1
    report.add("nested-archive", member, reason)


def scan_member(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, member: str, report: Report,
                limits: ScanLimits, patterns: tuple[str, ...], depth: int) -> None:
    """Read at most the configured budget and record partial content and nested coverage."""
    coverage = report.coverage
    if entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
        coverage.skipped += 1
        report.add("unsupported-compression", member, "Member uses a compression method outside the audit")
        inspect_member(report, member, MemberContent(), patterns)
        return
    budget = min(entry.file_size, limits.max_member_bytes, limits.max_total_bytes - coverage.bytes_budgeted)
    if budget == 0 and entry.file_size:
        coverage.skipped += 1
        report.add("scan-budget", member, "Total scan byte budget exhausted")
        inspect_member(report, member, MemberContent(), patterns)
        return
    coverage.bytes_budgeted += budget
    capture_zip = depth < limits.max_nested_depth and entry.file_size == budget and budget <= limits.max_nested_bytes
    try:
        with archive.open(entry) as source:
            data = read_member(source, budget, capture_zip)
    except PACKAGE_READ_ERRORS:
        coverage.skipped += 1
        report.add("unreadable-member", member, "Cannot read member or verify its checksum")
        inspect_member(report, member, MemberContent(), patterns)
        return
    coverage.bytes_read += data.bytes_read
    fully_read = data.bytes_read == entry.file_size
    if fully_read:
        coverage.fully_read += 1
    else:
        coverage.partially_read += 1
        report.add("partial-member", member, f"Scanned {data.bytes_read:,} of {entry.file_size:,} member bytes within the scan limits")
    if Path(entry.orig_filename.casefold()).suffix in ARCHIVE_EXTENSIONS or data.prefix.startswith(ARCHIVE_SIGNATURES):
        scan_nested(member, entry, data, report, limits, patterns, depth)
    inspect_member(report, member, data, patterns, fully_read=fully_read)


def main(argv: list[str] | None = None) -> int:
    """Run the release audit, emitting a JSON report and a CI exit status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Vemo Shield {__version__}")
    parser.add_argument("package", type=Path, help="APK, AAB or IPA file")
    parser.add_argument("--fail-on-warning", action="store_true", help="Return 1 for any finding")
    parser.add_argument("--max-member-bytes", type=int, default=DEFAULT_MEMBER_BYTES)
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_TOTAL_BYTES)
    parser.add_argument("--max-nested-depth", type=int, default=DEFAULT_NESTED_DEPTH)
    parser.add_argument("--max-nested-bytes", type=int, default=DEFAULT_NESTED_BYTES)
    parser.add_argument("--deny-path", action="append", default=[], help="Case-insensitive member path glob")
    args = parser.parse_args(argv)
    try:
        report = audit(args.package, max_member_bytes=args.max_member_bytes, max_total_bytes=args.max_total_bytes,
                       max_nested_depth=args.max_nested_depth, max_nested_bytes=args.max_nested_bytes,
                       denied_paths=tuple(args.deny_path))
    except PACKAGE_READ_ERRORS as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    print(json.dumps(report.payload(), indent=2, ensure_ascii=True))
    return int(args.fail_on_warning and bool(report.findings))


if __name__ == "__main__":
    raise SystemExit(main())

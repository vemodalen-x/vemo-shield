"""Inspect mobile release artifacts for assets that should stay off-device."""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass, field
import fnmatch
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
from typing import BinaryIO
import zipfile
import zlib


MIB = 1024 * 1024
DEFAULT_MEMBER_BYTES = 8 * MIB
DEFAULT_TOTAL_BYTES = 128 * MIB
MAX_ENTRIES = 100_000
MODEL_EXTENSIONS = {".onnx", ".tflite", ".gguf", ".safetensors", ".mlmodel", ".ort", ".pt", ".pth"}
MODEL_DIRECTORIES = (".mlmodelc", ".mlpackage")
ARCHIVE_EXTENSIONS = {".zip", ".jar", ".aar", ".apk", ".aab", ".ipa", ".7z", ".tar", ".gz", ".rar"}
ARCHIVE_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"\x1f\x8b", b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07")
PRIVATE_KEY = re.compile(rb"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY-----")
CREDENTIAL = re.compile(
    rb"(?i)\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token)"
    rb"[\"']?\s{0,16}[:=]\s{0,16}[\"']?[A-Za-z0-9_./+=-]{16,}"
)
IPA_MANIFEST = re.compile(r"Payload/[^/]+\.app/Info\.plist\Z")
PACKAGE_READ_ERRORS = (OSError, ValueError, RuntimeError, NotImplementedError, EOFError, zipfile.BadZipFile,
                       struct.error, zlib.error, OverflowError)


@dataclass(frozen=True)
class Finding:
    code: str
    member: str
    detail: str


@dataclass
class Coverage:
    files: int = 0
    fully_read: int = 0
    partially_read: int = 0
    skipped: int = 0
    bytes_read: int = 0
    bytes_budgeted: int = 0
    nested_archives: int = 0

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


def inspect_member(report: Report, member: str, data: bytes, denied_paths: tuple[str, ...],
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
            or data.startswith(b"GGUF") or data[4:8] == b"TFL3" or is_safetensors(data)):
        report.add("model-asset", member, "Model path or file signature")
        if fully_read:
            report.model_digests[member] = hashlib.sha256(data).hexdigest()
    if basename == "mapping.txt" or basename.endswith(".js.map") or suffix in {".pdb", ".dbg"} or any(
            p.endswith(".dsym") for p in parts):
        report.add("debug-artifact", member, "Debug symbols, source map or obfuscation mapping")
    if suffix in {".p12", ".pfx", ".jks", ".keystore"}:
        report.add("signing-material", member, "Possible private signing store")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        data = data.decode("utf-16", errors="ignore").encode("utf-8")
    if PRIVATE_KEY.search(data):
        report.add("private-key", member, "PEM private-key marker")
    if CREDENTIAL.search(data):
        report.add("embedded-credential", member, "Credential field with an inline value")


def safe_member_name(member: str) -> bool:
    """Reject ambiguous separators, control characters and traversal-like names."""
    parts = member.rstrip("/").split("/")
    return (all(p not in {"", ".", ".."} for p in parts)
            and not re.search(r"[\\:\x00-\x1f\x7f]", member))


def audit(path: Path, *, max_member_bytes: int = DEFAULT_MEMBER_BYTES, max_total_bytes: int = DEFAULT_TOTAL_BYTES,
          denied_paths: tuple[str, ...] = ()) -> Report:
    """Stream bounded member prefixes from a ZIP, preserving coverage and policy evidence."""
    if min(max_member_bytes, max_total_bytes) < 1:
        raise ValueError("Scan budgets must be positive")
    if path.suffix.lower() not in {".apk", ".aab", ".ipa"}:
        raise ValueError("Expected an APK, AAB or IPA file")
    patterns = tuple(pattern.casefold() for pattern in denied_paths)
    with path.open("rb") as stream:
        before = os.fstat(stream.fileno())
        sha256 = package_digest(stream)
        with zipfile.ZipFile(stream) as archive:
            entries = archive.infolist()
            if len(entries) > MAX_ENTRIES:
                raise ValueError(f"Package exceeds the {MAX_ENTRIES:,}-member inventory limit")
            names = {item.orig_filename for item in entries if not item.is_dir()}
            report = Report(package_format(path, names), sha256)
            seen = set()
            for entry in entries:
                member = entry.orig_filename
                if entry.is_dir() and safe_member_name(member):
                    continue
                report.coverage.files += 1
                if not safe_member_name(member) or stat.S_ISLNK(entry.external_attr >> 16):
                    report.add("unsafe-member", member, "Ambiguous path or symbolic link")
                    report.coverage.skipped += 1
                    continue
                identity = member.casefold()
                if identity in seen:
                    report.add("duplicate-member", member, "Duplicate or case-colliding member")
                    report.coverage.skipped += 1
                    continue
                seen.add(identity)
                scan_member(archive, entry, report, max_member_bytes, max_total_bytes, patterns)
        after = path.stat()
        if (before.st_size, before.st_mtime_ns, before.st_ino) != (after.st_size, after.st_mtime_ns, after.st_ino):
            raise ValueError("Package changed during inspection")
    return report


def scan_member(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, report: Report, member_limit: int,
                total_limit: int, patterns: tuple[str, ...]) -> None:
    """Read at most the remaining budget and report incomplete or nested coverage."""
    member = entry.orig_filename
    coverage = report.coverage
    if entry.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
        coverage.skipped += 1
        report.add("unsupported-compression", member, "Member uses a compression method outside the audit")
        inspect_member(report, member, b"", patterns)
        return
    budget = min(entry.file_size, member_limit, total_limit - coverage.bytes_budgeted)
    if budget == 0 and entry.file_size:
        coverage.skipped += 1
        report.add("scan-budget", member, "Total scan byte budget exhausted")
        inspect_member(report, member, b"", patterns)
        return
    coverage.bytes_budgeted += budget
    try:
        with archive.open(entry) as source:
            data = source.read(max(1, budget))
    except PACKAGE_READ_ERRORS:
        coverage.skipped += 1
        report.add("unreadable-member", member, "Cannot read member or verify its checksum")
        inspect_member(report, member, b"", patterns)
        return
    coverage.bytes_read += len(data)
    fully_read = len(data) == entry.file_size
    if fully_read:
        coverage.fully_read += 1
    else:
        coverage.partially_read += 1
        report.add("partial-member", member, "Member content was scanned only in part")
    if Path(member.casefold()).suffix in ARCHIVE_EXTENSIONS or data.startswith(ARCHIVE_SIGNATURES):
        coverage.nested_archives += 1
        report.add("nested-archive", member, "Nested archive contents were not inspected")
    inspect_member(report, member, data, patterns, fully_read=fully_read)


def main(argv: list[str] | None = None) -> int:
    """Run the release audit, emitting a JSON report and a CI exit status."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", type=Path, help="APK, AAB or IPA file")
    parser.add_argument("--fail-on-warning", action="store_true", help="Return 1 for any finding")
    parser.add_argument("--max-member-bytes", type=int, default=DEFAULT_MEMBER_BYTES)
    parser.add_argument("--max-total-bytes", type=int, default=DEFAULT_TOTAL_BYTES)
    parser.add_argument("--deny-path", action="append", default=[], help="Case-insensitive member path glob")
    args = parser.parse_args(argv)
    try:
        report = audit(args.package, max_member_bytes=args.max_member_bytes, max_total_bytes=args.max_total_bytes,
                       denied_paths=tuple(args.deny_path))
    except PACKAGE_READ_ERRORS as error:
        print(json.dumps({"error": str(error)}, ensure_ascii=True), file=sys.stderr)
        return 2
    print(json.dumps(report.payload(), indent=2, ensure_ascii=True))
    return int(args.fail_on_warning and bool(report.findings))


if __name__ == "__main__":
    raise SystemExit(main())

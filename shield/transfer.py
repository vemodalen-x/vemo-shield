"""Encrypt mobile packages for delivery and restore their original bytes."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
from tempfile import TemporaryFile
from typing import BinaryIO
import zipfile

from . import __version__
from .mobile import MAX_ENTRIES, MIB, PACKAGE_READ_ERRORS, ScanLimits, audit_stream, package_digest, package_format
from .output import pending_output
from .release import Policy, SHA256, decide, evaluate, load_policy


AGE_HEADER = b"age-encryption.org/v1\n"
RECIPIENT = re.compile(r"age1pq1[0-9a-z]+")
IDENTITY = re.compile(rb"AGE-SECRET-KEY-PQ-1[0-9A-Z]+")
MAX_IDENTITY_BYTES = 64 * 1024
NO_CONSOLE = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def resolve_tool(executable: str) -> str | None:
    """Use an explicit tool path or an absolute PATH directory, skipping implicit CWD lookup."""
    path = Path(executable)
    if path.name != executable:
        candidates = [path.absolute()]
    else:
        folders = map(Path, os.get_exec_path())
        candidates = [folder / path for folder in folders if folder.is_absolute()]
    for candidate in candidates:
        if os.name == "nt" and candidate.suffix.lower() != ".exe":
            candidate = candidate.with_name(candidate.name + ".exe")
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


resolve_age = resolve_tool


def inspect_package(path: Path, stream: BinaryIO) -> str:
    """Check the mobile container layout and rewind for transfer or hashing."""
    with zipfile.ZipFile(stream) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES:
            raise ValueError(f"Package exceeds the {MAX_ENTRIES:,}-member inventory limit")
        kind = package_format(path, {entry.orig_filename for entry in entries if not entry.is_dir()})
    stream.seek(0)
    return kind


def encrypt_bytes(command: list[str], source: BinaryIO, encrypted: BinaryIO) -> str:
    """Hash the exact bytes streamed to age, including files larger than memory."""
    digest = hashlib.sha256()
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=encrypted, stderr=subprocess.DEVNULL,
                          creationflags=NO_CONSOLE) as process:
        try:
            assert process.stdin is not None
            with process.stdin as channel:
                for block in iter(lambda: source.read(MIB), b""):
                    channel.write(block)
                    digest.update(block)
        except BrokenPipeError:
            raise RuntimeError("age could not encrypt the package. Check the recipient key and age version.") from None
        if process.wait() != 0:
            raise RuntimeError("age could not encrypt the package. Check the recipient key and age version.")
    return digest.hexdigest()


def seal(age: str, package: Path, destination: Path, recipients: list[str], required_hash: str | None) -> dict:
    """Create a standard age file and bind optional audit evidence to its plaintext."""
    if destination.suffix.lower() != ".age":
        raise ValueError("The encrypted output filename must end in .age")
    if not package.is_file():
        raise ValueError("The package must be a readable file")
    if any(not RECIPIENT.fullmatch(recipient) for recipient in recipients):
        raise ValueError("Supply a native age post-quantum public key for every recipient")
    command = [age, "--encrypt"]
    for recipient in recipients:
        command.extend(["--recipient", recipient])
    with package.open("rb") as source, pending_output(destination) as encrypted:
        before = os.fstat(source.fileno())
        kind = inspect_package(package, source)
        plaintext_hash = encrypt_bytes(command, source, encrypted)
        after = os.fstat(source.fileno())
        if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
            raise ValueError("Package changed during encryption")
        if required_hash is not None and plaintext_hash != required_hash:
            raise ValueError("Encrypted bytes do not match the package audited by the release policy")
        encrypted.seek(0)
        if encrypted.read(len(AGE_HEADER)) != AGE_HEADER:
            raise ValueError("age did not write a binary age envelope")
        encrypted.seek(0)
        envelope_hash = package_digest(encrypted)
    return {"status": "sealed", "format": kind, "package_sha256": plaintext_hash, "envelope_sha256": envelope_hash}


def native_identity(path: Path) -> bytes:
    """Read native keys only. Pass them through a pipe rather than command arguments."""
    if not path.is_file():
        raise ValueError("The identity must be a readable age key file")
    with path.open("rb") as identity:
        raw = identity.read(MAX_IDENTITY_BYTES + 1)
    if len(raw) > MAX_IDENTITY_BYTES:
        raise ValueError("The age identity file is too large")
    keys = [line for line in raw.splitlines() if line and not line.startswith(b"#")]
    if not keys or any(not IDENTITY.fullmatch(line) for line in keys):
        raise ValueError("Use a native age post-quantum identity from age-keygen")
    return b"\n".join(keys) + b"\n"


def restore(age: str, envelope: Path, destination: Path, identity: Path, expected_hash: str | None,
            *, policy: Policy | None = None) -> dict:
    """Publish an installable-format output only after age and package checks finish."""
    if not envelope.is_file():
        raise ValueError("The encrypted input must be a readable file")
    if os.path.lexists(destination):
        raise FileExistsError(f"Output already exists: {destination}")
    if expected_hash is not None:
        expected_hash = expected_hash.lower()
        if not SHA256.fullmatch(expected_hash):
            raise ValueError("Expected SHA-256 must contain 64 hexadecimal digits")
    keys = native_identity(identity)
    command = [age, "--decrypt", "--identity", "-", str(envelope.absolute())]
    with TemporaryFile(mode="w+b") as package:
        result = subprocess.run(command, input=keys, stdout=package, stderr=subprocess.DEVNULL,
                                creationflags=NO_CONSOLE)
        if result.returncode != 0:
            raise ValueError("age authentication or decryption failed")
        package.seek(0)
        if policy is None:
            kind = inspect_package(destination, package)
            digest = package_digest(package)
        else:
            limits = ScanLimits(policy.max_member_bytes, policy.max_total_bytes,
                                policy.max_nested_depth, policy.max_nested_bytes)
            report = audit_stream(destination, package, limits, policy.deny_paths)
            kind, digest = report.format, report.sha256
        if expected_hash is not None and digest != expected_hash:
            raise ValueError("Restored package SHA-256 differs from the expected digest")
        if policy is not None:
            audit = decide(destination, report, policy)
            if audit["status"] != "pass":
                return {"status": "blocked", "policy_sha256": policy.sha256, "audit": audit}
        with pending_output(destination) as output:
            shutil.copyfileobj(package, output, length=MIB)
    return {"status": "restored", "format": kind, "package_sha256": digest}


def main(argv: list[str] | None = None) -> int:
    """Dispatch package transfer operations and emit a JSON receipt."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Vemo Shield {__version__}")
    parser.add_argument("--age", default="age", help="Trusted age executable, default from PATH")
    subcommands = parser.add_subparsers(dest="command", required=True)
    encrypt = subcommands.add_parser("seal", help="Encrypt for one or more native age recipients")
    encrypt.add_argument("source", type=Path, help="APK, AAB or IPA")
    encrypt.add_argument("output", type=Path, help="New .age file")
    encrypt.add_argument("--recipient", required=True, action="append")
    encrypt.add_argument("--policy", type=Path, help="Require the package to pass this release policy first")
    decrypt = subcommands.add_parser("open", help="Authenticate, decrypt and restore the package")
    decrypt.add_argument("source", type=Path, help="Encrypted package")
    decrypt.add_argument("output", type=Path, help="New APK, AAB or IPA file")
    decrypt.add_argument("--identity", required=True, type=Path)
    decrypt.add_argument("--expect-sha256", help="Verify the restored package against a trusted digest")
    args = parser.parse_args(argv)

    try:
        age = resolve_age(args.age)
        if age is None:
            raise ValueError("age was not found. Install age 1.4 or later, or supply --age PATH.")
        if args.command == "seal":
            audited_hash = None
            if args.policy is not None:
                policy = load_policy(args.policy)
                audit = evaluate(args.source, policy)
                if audit["status"] != "pass":
                    print(json.dumps({"status": audit["status"], "policy_sha256": policy.sha256, "audit": audit}))
                    return 1 if audit["status"] == "blocked" else 2
                audited_hash = audit["sha256"]
            receipt = seal(age, args.source, args.output, args.recipient, audited_hash)
            if args.policy is not None:
                receipt["policy_sha256"] = policy.sha256
        else:
            receipt = restore(age, args.source, args.output, args.identity, args.expect_sha256)
    except PACKAGE_READ_ERRORS as error:
        print(json.dumps({"status": "error", "error": str(error)}))
        return 2
    print(json.dumps(receipt, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

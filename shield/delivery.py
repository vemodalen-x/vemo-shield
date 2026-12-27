"""Create or verify a signed, policy-bound mobile delivery bundle."""

from __future__ import annotations

import argparse
import base64
from contextlib import nullcontext
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from zipfile import ZIP_STORED, ZipFile

from . import __version__
from .mobile import MIB, PACKAGE_READ_ERRORS
from .output import pending_output
from .release import Policy, SHA256, evaluate, load_policy
from .transfer import NO_CONSOLE, resolve_tool, restore, seal


NAMESPACE = "vemo-shield-delivery-v1"
BUILD_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9._+@/-]{0,127}")
METADATA_MAX = 16 * 1024
ENVELOPE_MAX = 2000 * MIB
MEMBERS = {"manifest.json", "manifest.sig", "package.age"}
FIELDS = {"schema_version", "build_id", "format", "policy_sha256", "package_sha256", "envelope_sha256"}


def canonical(document: dict) -> bytes:
    """One byte representation for every signed manifest."""
    return (json.dumps(document, sort_keys=True, separators=(",", ":")) + "\n").encode("ascii")


def run_ssh(tool: str, operation: str, options: list[str], message: bytes) -> bytes:
    """Use the OpenSSH file-signing namespace without a shell or interactive prompts."""
    try:
        result = subprocess.run(
            [tool, "-Y", operation, "-n", NAMESPACE, *options], input=message,
            capture_output=True, timeout=30, env={**os.environ, "SSH_ASKPASS_REQUIRE": "never"},
            start_new_session=os.name != "nt",
            creationflags=NO_CONSOLE,
        )
    except subprocess.TimeoutExpired:
        raise ValueError(f"OpenSSH {operation} timed out") from None
    if result.returncode:
        raise ValueError(f"OpenSSH {operation} failed. Check the signing key and signature.")
    return result.stdout


def trust_key(path: Path) -> bytes:
    """Accept exactly one bare Ed25519 public key, never authorized_keys options."""
    with path.open("rb") as source:
        data = source.read(METADATA_MAX + 1)
    if len(data) > METADATA_MAX or len(data.splitlines()) != 1:
        raise ValueError("Expected one Ed25519 public key")
    fields = data.split()
    if len(fields) < 2 or fields[0] != b"ssh-ed25519":
        raise ValueError("Expected one Ed25519 public key")
    decoded = base64.b64decode(fields[1], validate=True)
    if len(decoded) != 51 or not decoded.startswith(b"\0\0\0\x0bssh-ed25519\0\0\0\x20"):
        raise ValueError("Malformed Ed25519 public key")
    return b"publisher ssh-ed25519 " + base64.b64encode(decoded) + b"\n"


def authenticate(tool: str, public: Path, raw: bytes, signature: bytes, work: Path) -> None:
    """Check the exact bytes against a trusted key obtained outside the bundle."""
    allowed, sig = work / "allowed", work / "signature"
    allowed.write_bytes(trust_key(public))
    sig.write_bytes(signature)
    run_ssh(tool, "verify", ["-I", "publisher", "-f", str(allowed), "-s", str(sig)], raw)


def copy_digest(source, output) -> str:
    """Hash and copy the same stream, enforcing the bundle size even on a changing input."""
    digest = hashlib.sha256()
    count = 0
    for block in iter(lambda: source.read(MIB), b""):
        count += len(block)
        if count > ENVELOPE_MAX:
            raise ValueError("Envelope exceeds the 2000 MiB delivery limit")
        digest.update(block)
        if output is not None:
            output.write(block)
    return digest.hexdigest()


def create(args, policy: Policy, ssh: str, work: Path) -> dict:
    """Audit, encrypt and sign. Publish the bundle only after self-verification."""
    if args.output.suffix.lower() != ".shield":
        raise ValueError("Use a new .shield output file")
    audit = evaluate(args.source, policy)
    if audit["status"] != "pass":
        return {"status": audit["status"], "policy_sha256": policy.sha256, "audit": audit}
    age = resolve_tool(args.age)
    if age is None:
        raise ValueError("Cannot locate age")
    envelope = work / "package.age"
    receipt = seal(age, args.source, envelope, args.recipient, audit["sha256"])
    manifest = {"schema_version": 1, "build_id": args.build_id, "policy_sha256": policy.sha256,
                "format": receipt["format"], "package_sha256": receipt["package_sha256"],
                "envelope_sha256": receipt["envelope_sha256"]}
    raw = canonical(manifest)
    signature = run_ssh(ssh, "sign", ["-f", str(args.sign_key.absolute())], raw).replace(b"\r\n", b"\n")
    authenticate(ssh, Path(str(args.sign_key) + ".pub"), raw, signature, work)
    with pending_output(args.output) as target, ZipFile(target, "w", allowZip64=False) as archive:
        archive.writestr("manifest.json", raw)
        archive.writestr("manifest.sig", signature)
        with envelope.open("rb") as source, archive.open("package.age", "w") as out:
            if copy_digest(source, out) != manifest["envelope_sha256"]:
                raise ValueError("Envelope changed during packaging")
    return {"status": "created", "manifest": manifest}


def validate_manifest(raw: bytes, policy: Policy, build_id: str) -> dict:
    """Reject alternate encodings, unknown fields, unexpected policies and replayed builds."""
    document = json.loads(raw)
    if not isinstance(document, dict) or set(document) != FIELDS or raw != canonical(document):
        raise ValueError("Invalid delivery manifest")
    if type(document["schema_version"]) is not int or document["schema_version"] != 1:
        raise ValueError("Unsupported delivery schema")
    if document["format"] not in ("APK", "IPA", "AAB"):
        raise ValueError("Invalid signed package format")
    for field in ("package_sha256", "policy_sha256", "envelope_sha256"):
        if not isinstance(document[field], str) or not SHA256.fullmatch(document[field]):
            raise ValueError("Invalid signed digest")
    if document["build_id"] != build_id or document["policy_sha256"] != policy.sha256:
        raise ValueError("Delivery does not match the expected build or policy")
    return document


def open_bundle(stream) -> ZipFile:
    """Bound the central directory before ZipFile allocates objects for untrusted entries."""
    end = stream.seek(0, os.SEEK_END)
    if not 42 <= end <= ENVELOPE_MAX + 3 * METADATA_MAX:
        raise ValueError("Invalid delivery size")
    stream.seek(-42, os.SEEK_END)
    trailer = stream.read(42)
    marker, disk, start, count, total, size, offset, comment = struct.unpack("<4s4H2IH", trailer[20:])
    if (marker != b"PK\x05\x06" or disk or start or comment or count != 3 or total != 3
            or size > METADATA_MAX or offset + size != end - 22 or trailer.startswith(b"PK\x06\x07")):
        raise ValueError("Expected a three-entry Shield ZIP without ZIP64 or comments")
    return ZipFile(stream)


def verify(args, policy: Policy, ssh: str, work: Path) -> dict:
    """Authenticate the manifest and the exact ciphertext snapshot used for recovery."""
    with args.source.open("rb") as source, open_bundle(source) as archive:
        entries = archive.infolist()
        if len(entries) != len(MEMBERS) or {entry.orig_filename for entry in entries} != MEMBERS:
            raise ValueError("Unexpected delivery members")
        for entry in entries:
            cap = ENVELOPE_MAX if entry.filename == "package.age" else METADATA_MAX
            if (entry.compress_type != ZIP_STORED or entry.flag_bits & 1 or
                    entry.compress_size != entry.file_size or not 0 < entry.file_size <= cap):
                raise ValueError("Invalid delivery member size or encoding")
        raw = archive.read("manifest.json")
        authenticate(ssh, args.trusted_key, raw, archive.read("manifest.sig"), work)
        document = validate_manifest(raw, policy, args.build_id)
        snapshot = (work / "package.age").open("xb") if args.command == "open" else nullcontext()
        with snapshot as output, archive.open("package.age") as stream:
            if copy_digest(stream, output) != document["envelope_sha256"]:
                raise ValueError("Envelope digest mismatch")
    return document


def main(argv: list[str] | None = None) -> int:
    """Run the signed delivery CLI with machine-readable results."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Vemo Shield {__version__}")
    parser.add_argument("--age", default="age")
    parser.add_argument("--ssh-keygen", default="ssh-keygen")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("create", "verify", "open"):
        command = commands.add_parser(name)
        command.add_argument("source", type=Path)
        command.add_argument("--build-id", required=True)
        command.add_argument("--policy", required=True, type=Path)
        if name == "create":
            command.add_argument("output", type=Path)
            command.add_argument("--recipient", action="append", required=True)
            command.add_argument("--sign-key", type=Path, required=True)
        else:
            command.add_argument("--trusted-key", type=Path, required=True)
            if name == "open":
                command.add_argument("output", type=Path)
                command.add_argument("--identity", required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        if not BUILD_ID.fullmatch(args.build_id):
            raise ValueError("Invalid build ID")
        policy = load_policy(args.policy)
        ssh = resolve_tool(args.ssh_keygen)
        if not ssh:
            raise ValueError("Cannot locate ssh-keygen")
        with TemporaryDirectory(prefix="shield-delivery-") as directory:
            work = Path(directory)
            if args.command == "create":
                result = create(args, policy, ssh, work)
            else:
                manifest = verify(args, policy, ssh, work)
                result = {"status": "verified", "manifest": manifest}
                if args.command == "open":
                    if args.output.suffix.lower() != "." + manifest["format"].lower():
                        raise ValueError("Destination extension differs from the signed format")
                    age = resolve_tool(args.age)
                    if age is None:
                        raise ValueError("Cannot locate age")
                    receipt = restore(age, work / "package.age", args.output, args.identity,
                                      manifest["package_sha256"], policy=policy)
                    result = {**receipt, "manifest": manifest}
    except PACKAGE_READ_ERRORS as exc:
        result = {"status": "error", "error": str(exc)}
    print(json.dumps(result, indent=2))
    return {"blocked": 1, "error": 2}.get(result["status"], 0)


if __name__ == "__main__":
    raise SystemExit(main())

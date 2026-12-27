"""Protect a JSON resource before building a native app, then check the final package."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
from zipfile import ZipFile

from . import __version__
from .mobile import MAX_ENTRIES, MIB, PACKAGE_READ_ERRORS, package_digest, package_format, safe_member_name
from .output import pending_output
from .release import unique_fields

MAGIC = b"VSA1"
LIMIT = MIB
OVERHEAD = len(MAGIC) + 12 + 16
MAX_INSPECT = 256 * MIB


def _aes():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise ValueError("Install vemo-shield[assets] for resource encryption") from None
    return AESGCM


def _read(path: Path, limit: int) -> bytes:
    with path.open("rb") as stream:
        value = stream.read(limit + 1)
    if len(value) > limit:
        raise ValueError(f"File exceeds the {limit}-byte limit")
    return value


def new_key(path: Path) -> dict:
    """Generate an independent high-entropy resource key without printing it."""
    if path.suffix.lower() != ".key":
        raise ValueError("Use a .key file outside the app project")
    with pending_output(path) as output:
        output.write(_aes().generate_key(bit_length=256).hex().encode("ascii") + b"\n")
    return {"status": "generated"}


def read_key(path: Path) -> bytes:
    encoded = _read(path, 66).strip()
    if not re.fullmatch(rb"[a-fA-F0-9]{64}", encoded):
        raise ValueError("Expected a 64-digit hexadecimal resource key")
    return bytes.fromhex(encoded.decode("ascii"))


def resource(path: Path) -> bytes:
    if path.suffix.lower() != ".json":
        raise ValueError("Choose a UTF-8 JSON resource")
    data = _read(path, LIMIT)
    try:
        doc = json.loads(data.decode("utf-8"), object_pairs_hook=unique_fields, parse_constant=_invalid_number)
    except (ValueError, RecursionError):
        raise ValueError("Invalid UTF-8 JSON or duplicate fields") from None
    if not isinstance(doc, dict) or not doc:
        raise ValueError("Expected a nonempty JSON object")
    return data


def _invalid_number(value):
    raise ValueError("Invalid number")


def protect(source: Path, key_path: Path, destination: Path) -> dict:
    """Write the native readers' versioned AES-256-GCM data format."""
    if destination.suffix.lower() != ".vsa":
        raise ValueError("Use a .vsa resource output")
    content = resource(source)
    key = read_key(key_path)
    nonce = os.urandom(12)
    blob = MAGIC + nonce + _aes()(key).encrypt(nonce, content, MAGIC)
    with pending_output(destination) as output:
        output.write(blob)
    return {"status": "protected", "bytes": len(blob), "asset_sha256": hashlib.sha256(blob).hexdigest()}


def unseal(blob: bytes, key: bytes) -> bytes:
    """Authenticate the complete data before any JSON parsing."""
    aes = _aes()
    from cryptography.exceptions import InvalidTag
    if not OVERHEAD < len(blob) <= LIMIT + OVERHEAD or not blob.startswith(MAGIC):
        raise ValueError("Invalid protected resource")
    try:
        return aes(key).decrypt(blob[4:16], blob[16:], MAGIC)
    except InvalidTag:
        raise ValueError("Resource authentication failed") from None


def verify(package: Path, source: Path, key_path: Path) -> dict:
    """Validate the exact packaged resource and check direct members for copies of the inputs."""
    key, plain = read_key(key_path), resource(source)
    needles = (plain, key, key.hex().encode(), key.hex().upper().encode())
    with package.open("rb") as stream, ZipFile(stream) as archive:
        entries = archive.infolist()
        if len(entries) > MAX_ENTRIES or sum(e.file_size for e in entries) > MAX_INSPECT:
            raise ValueError("Package exceeds resource verification limits")
        names = {e.orig_filename for e in entries}
        if len(names) != len(entries) or any(not safe_member_name(name) for name in names):
            raise ValueError("Ambiguous package inventory")
        kind = package_format(package, names)
        if kind == "IPA":
            info = next(name for name in names if re.fullmatch(r"Payload/[^/]+\.app/Info\.plist", name))
            target = info.removesuffix("Info.plist") + "shield.vsa"
        else:
            target = ("base/" if kind == "AAB" else "") + "assets/shield.vsa"
        if target not in names or archive.getinfo(target).file_size > LIMIT + OVERHEAD:
            raise ValueError("Missing or oversized shield.vsa resource")
        blob = archive.read(target)
        if unseal(blob, key) != plain:
            raise ValueError("Resource differs from the requested input")
        for member in entries:
            if member.file_size > 64 * MIB:
                raise ValueError("Resource check cannot inspect a member over 64 MiB")
            content = archive.read(member)
            if any(value in content for value in needles):
                raise ValueError("A direct package member contains the source or resource key")
        stream.seek(0)
        digest = package_digest(stream)
    return {"status": "verified", "format": kind, "sha256": digest, "member": target,
            "direct_members": len(entries), "asset_sha256": hashlib.sha256(blob).hexdigest()}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Vemo Shield {__version__}")
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("keygen").add_argument("key", type=Path)
    for name in ("protect", "verify"):
        cmd = commands.add_parser(name)
        cmd.add_argument("source", type=Path)
        cmd.add_argument("target", type=Path)
        cmd.add_argument("--key", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.action == "keygen":
            result = new_key(args.key)
        elif args.action == "protect":
            result = protect(args.source, args.key, args.target)
        else:
            result = verify(args.target, args.source, args.key)
    except PACKAGE_READ_ERRORS as error:
        print(json.dumps({"status": "error", "error": str(error)}))
        return 2
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

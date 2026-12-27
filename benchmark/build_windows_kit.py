"""Assemble the Windows x64 kit from a built Shield wheel and the pinned age release."""

import argparse
from hashlib import sha256
from pathlib import Path
from zipfile import ZIP_DEFLATED, ZipFile

from setup_age_ci import ASSETS


ROOT = Path(__file__).resolve().parents[1]
FILES = (
    "docs/desktop.md", "docs/desktop.png", "docs/audit-example.png",
    "README.md", "README.zh-CN.md", "CHANGELOG.md", "docs/delivery.md", "docs/installation.md",
    "docs/release-gate.md", "docs/transfer.md", "examples/shield-export.sh", "examples/shield.gradle",
    "benchmark/README.md", "benchmark/results.json", "benchmark/transfer-results.json",
    "benchmark/delivery-results.json", "benchmark/release-policy.json",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wheel", type=Path, required=True)
    parser.add_argument("--age-zip", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    expected = ASSETS["Windows", "amd64"][1]
    if sha256(args.age_zip.read_bytes()).hexdigest() != expected:
        raise ValueError("Pinned Windows age archive checksum differs")

    content = {name: (ROOT / name).read_bytes() for name in FILES}
    content["release-policy.json"] = b'{"schema_version":1}\n'
    content[args.wheel.name] = args.wheel.read_bytes()
    with ZipFile(args.age_zip) as age:
        for binary in ("age/age.exe", "age/age-keygen.exe", "age/LICENSE"):
            content[binary] = age.read(binary)
    checksums = "".join(f"{sha256(blob).hexdigest()}  {name}\n" for name, blob in sorted(content.items()))
    content["SHA256SUMS.txt"] = checksums.encode("utf-8")

    with ZipFile(args.output, "w", compression=ZIP_DEFLATED) as archive:
        for name, blob in sorted(content.items()):
            archive.writestr(name, blob)
    print(f"{sha256(args.output.read_bytes()).hexdigest()}  {args.output.name}")


if __name__ == "__main__":
    main()

"""Exercise an installed signed-delivery CLI outside its source tree."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from verify_transfer import SAMPLES, require


def invoke(work, *args, expected=0):
    result = subprocess.run(list(map(str, args)), cwd=work, capture_output=True, timeout=120)
    require(result.returncode == expected, f"{Path(args[0]).name} exited {result.returncode}, expected {expected}")
    return result.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--delivery", required=True, type=Path)
    parser.add_argument("--age", required=True, type=Path)
    parser.add_argument("--samples", required=True, type=Path)
    parser.add_argument("--aab", required=True, type=Path)
    parser.add_argument("--summary", required=True, type=Path)
    args = parser.parse_args()
    age, delivery = args.age.resolve(), args.delivery.resolve()
    age_keygen = age.with_name("age-keygen.exe" if os.name == "nt" else "age-keygen")
    cli = [delivery, "--age", age]
    sources = [(args.samples.resolve() / item["file"], item["upstream_sha256"]) for item in SAMPLES]
    sources.append((args.aab.resolve(), sha256(args.aab.read_bytes()).hexdigest()))
    with TemporaryDirectory(prefix="shield-benchmark-") as folder:
        work = Path(folder)
        version = invoke(work, delivery, "--version").decode().strip()
        key = work / "publisher.key"
        invoke(work, "ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key)
        invoke(work, age_keygen, "-o", "recipient.key")
        recipient = invoke(work, age_keygen, "-y", "recipient.key").decode().strip()
        policy = work / "policy.json"
        policy.write_bytes(b'{"schema_version":1}\n')
        evidence = []
        for source, digest in sources:
            require(sha256(source.read_bytes()).hexdigest() == digest, f"Source mismatch for {source.name}")
            stem = source.suffix[1:]
            bundle = work / f"{stem}.shield"
            output = work / f"restored.{stem}"
            build = f"benchmark-{stem}-{digest[:12]}"
            common = ["--policy", policy, "--build-id", build]
            create = invoke(work, *cli, "create", source, bundle, "--recipient", recipient, "--sign-key", key, *common)
            manifest = json.loads(create)["manifest"]
            trust = ["--trusted-key", str(key) + ".pub"]
            verified = json.loads(invoke(work, *cli, "verify", bundle, *trust, *common))
            require(verified["manifest"] == manifest and manifest["package_sha256"] == digest, "Manifest mismatch")
            receive = [*cli, "open", bundle, output, "--identity", "recipient.key", *trust, *common]
            invoke(work, *receive, "--build-id", "wrong-build", expected=2)
            require(not output.exists(), "Unexpected output for wrong build")
            opened = json.loads(invoke(work, *receive))
            require(opened["status"] == "restored" and output.read_bytes() == source.read_bytes(), "Recovery mismatch")
            evidence.append({"sample": source.name, "manifest": manifest, "verified": True,
                             "wrong_build_rejected_without_output": True, "restored_bytes_identical": True})
    args.summary.write_text(json.dumps({"version": version, "samples": evidence}, indent=2) + "\n", encoding="utf-8")
    print(f"{version} verified {len(evidence)} signed deliveries")


if __name__ == "__main__":
    main()

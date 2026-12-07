"""Verify encrypted delivery against pinned public Android and iOS packages."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import plistlib
import subprocess
import sys
from tempfile import TemporaryDirectory
import zipfile


ROOT = Path(__file__).resolve().parents[1]
SAMPLES = (
    {"file": "ApiDemos-debug.apk", "format": "apk", "license": "Apache-2.0",
     "source": "https://github.com/appium/android-apidemos/releases/tag/v6.0.18",
     "upstream_sha256": "a9eecf37b26cd084855c530db81c2bb1b91f4c1b095a04f47aa7c20e2791f686"},
    {"file": "termoso-0.12.1-ios.ipa", "format": "ipa", "license": "AGPL-3.0",
     "source": "https://github.com/termoso/termoso/releases/tag/v0.12.1",
     "upstream_sha256": "91753f0931aaeeb5717da6269f4ee9106f657c42f616236ddae4d6252a5a93c2"},
)


def capture(argv, timeout=120):
    """Run a local verification command without mixing stderr into its evidence."""
    return subprocess.run(list(map(str, argv)), cwd=ROOT, capture_output=True, timeout=timeout)


def require(condition, message):
    """Treat missing or partial evidence as a benchmark failure."""
    if not condition:
        raise RuntimeError(message)


def inventory(rea, path, digest, kind):
    """Summarize REA's complete package inventory linked to the exact tested file."""
    result = capture([*rea, "inspect-artifact", path, "--detail", "complete", "--json", "--no-retain"])
    require(result.returncode == 0, f"REA package inventory failed for {path.name}")
    evidence = json.loads(result.stdout)
    subject = evidence["subject"]["identity"]
    require(subject["sha256"] == digest and subject["format"] == kind, f"Unexpected REA subject for {path.name}")
    inventory_record, = (step["evidence"] for step in evidence["normalized_result"]["substeps"]
                         if step["operation"] == "inventory_artifact" and step["status"] == "completed")
    facts = inventory_record["normalized_result"]
    require(facts["coverage"] == {"scope": "container-entries", "status": "complete"}, "Partial REA package inventory")
    members = {item["logical_path"] for item in facts["occurrences"]}
    return {"format": kind, "member_count": len(members), "evidence_id": inventory_record["evidence_id"]}, members


def compare_audit(original, restored):
    """Check that the recovered package produces the same inspection report."""
    reports = []
    for path in (original, restored):
        result = capture([sys.executable, "-m", "shield.mobile", path])
        require(result.returncode == 0, f"Vemo Shield could not audit {path.name}")
        reports.append(json.loads(result.stdout))
    require(reports[0] == reports[1], f"Audit changed after restoring {original.name}")
    report = reports[0]
    return {"reports_equal": True, "finding_codes": sorted({item["code"] for item in report["findings"]}),
            "coverage_complete": report["coverage"]["complete"], "coverage": report["coverage"]}


def inspect_iphoneos_package(path):
    """Confirm that the real IPA contains an iPhoneOS Mach-O executable."""
    with zipfile.ZipFile(path) as archive:
        members = archive.namelist()
        manifest, = (name for name in members if name.startswith("Payload/") and name.count("/") == 2
                     and name.endswith(".app/Info.plist"))
        info = plistlib.loads(archive.read(manifest))
        root = manifest.rsplit("/", 1)[0]
        executable = f"{root}/{info['CFBundleExecutable']}"
        with archive.open(executable) as binary:
            magic = binary.read(4)
        require(info["DTPlatformName"] == "iphoneos" and magic in (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"),
                "IPA does not contain the expected device executable")
        return {"platform": info["DTPlatformName"], "bundle_id": info["CFBundleIdentifier"],
                "macho_bytes": archive.getinfo(executable).file_size,
                "embedded_profile_present": f"{root}/embedded.mobileprovision" in members}


def test_failures(cli, ciphertext, source, identity, wrong_identity, scratch):
    """Confirm all negative cases leave the requested output absent."""
    data = ciphertext.read_bytes()
    tampered = scratch / "tampered.age"
    tampered.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
    truncated = scratch / "truncated.age"
    truncated.write_bytes(data[:-1])
    destination = scratch / f"should-not-exist{source.suffix}"
    cases = (
        ("wrong_identity", ciphertext, wrong_identity, []),
        ("tampered_tail", tampered, identity, []),
        ("truncated_tail", truncated, identity, []),
        ("wrong_expected_sha256", ciphertext, identity, ["--expect-sha256", "0" * 64]),
    )
    outcomes = {}
    for name, envelope, key, extras in cases:
        result = capture([*cli, "open", envelope, destination, "--identity", key, *extras])
        require(result.returncode == 2 and not destination.exists(), f"Unsafe failure for {name}")
        require(not list(scratch.glob(".vemo-shield-*")), f"Left a transfer temporary file for {name}")
        outcomes[name] = {"exit_code": result.returncode, "output_created": False}
    return outcomes


def verify_policy_transfer(source, scratch, cli, recipient, digest):
    """Seal with the defaults, then confirm an intentionally constrained scan still blocks."""
    policy = scratch / "policy.json"
    policy.write_text('{"schema_version":1}\n', encoding="utf-8")
    destination = scratch / "audited.age"
    result = capture([*cli, "seal", source, destination, "--recipient", recipient, "--policy", policy])
    require(result.returncode == 0 and destination.is_file(), f"Default policy blocked {source.name}")
    receipt = json.loads(result.stdout)
    require(receipt["package_sha256"] == digest, "Audited package hash differs from the upstream hash")

    if source.suffix == ".apk":
        constrained, code = {"max_nested_depth": 0}, "nested-archive"
    else:
        constrained, code = {"max_member_bytes": 8 * 1024 * 1024}, "partial-member"
    policy.write_text(json.dumps({"schema_version": 1, **constrained}) + "\n", encoding="utf-8")
    rejected_path = scratch / "blocked.age"
    rejected = capture([*cli, "seal", source, rejected_path, "--recipient", recipient, "--policy", policy])
    require(rejected.returncode == 1 and not rejected_path.exists(), f"Coverage gap did not block {source.name}")
    rejection = json.loads(rejected.stdout)
    findings = rejection["audit"]["findings"]
    require({item["code"] for item in findings} == {code}, f"Unexpected policy findings for {source.name}")
    return {
        "default": {"policy_sha256": receipt["policy_sha256"], "exit_code": result.returncode,
                    "status": receipt["status"], "envelope_created": destination.exists()},
        "constrained": {"limits": constrained, "policy_sha256": rejection["policy_sha256"],
                        "exit_code": rejected.returncode, "status": rejection["status"],
                        "envelope_created": rejected_path.exists(), "findings": findings},
    }


def verify_sample(sample, source, scratch, age, keygen, cli, rea, apksigner):
    """Test sealing, independent decryption, restore, signature and REA evidence."""
    scratch.mkdir()
    expected = sample["upstream_sha256"]
    original = source.read_bytes()
    require(hashlib.sha256(original).hexdigest() == expected, f"Upstream digest mismatch for {source.name}")
    identity, wrong = scratch / "recipient.key", scratch / "wrong.key"
    for key in (identity, wrong):
        require(capture([keygen, "-o", key]).returncode == 0, "Could not generate a benchmark key")
    recipient = capture([keygen, "-y", identity]).stdout.decode("ascii").strip()
    ciphertext = scratch / (source.name + ".age")
    restored = scratch / source.name
    sealed = capture([*cli, "seal", source, ciphertext, "--recipient", recipient])
    require(sealed.returncode == 0 and json.loads(sealed.stdout)["package_sha256"] == expected,
            f"Encryption failed for {source.name}")
    opened = capture([*cli, "open", ciphertext, restored, "--identity", identity, "--expect-sha256", expected])
    require(opened.returncode == 0 and restored.read_bytes() == original, f"Restore differed for {source.name}")
    independent = capture([age, "--decrypt", "--identity", identity, ciphertext])
    require(independent.returncode == 0 and independent.stdout == original, "Native age interoperability failed")
    negative = test_failures(cli, ciphertext, source, identity, wrong, scratch)
    kind = sample["format"]
    before, before_members = inventory(rea, source, expected, kind)
    after, after_members = inventory(rea, restored, expected, kind)
    require(before_members == after_members and bool(before_members), "Restored REA inventory differs")
    encrypted = capture([*rea, "inspect-artifact", ciphertext, "--detail", "complete", "--json", "--no-retain"])
    require(encrypted.returncode != 0, "REA unexpectedly accepted the encrypted file as an inspectable package")
    result = {
        **sample,
        "source_bytes": len(original),
        "encrypted_bytes": ciphertext.stat().st_size,
        "envelope_sha256": json.loads(sealed.stdout)["envelope_sha256"],
        "restored_sha256": json.loads(opened.stdout)["package_sha256"],
        "restored_bytes_identical": True,
        "native_age_interop": True,
        "negative_cases": negative,
        "policy_transfer": verify_policy_transfer(source, scratch, cli, recipient, expected),
        "shield_audit": compare_audit(source, restored),
        "rea": {"original": before, "restored": after, "inventories_equal": True,
                "encrypted_inspection_exit": encrypted.returncode},
    }
    if kind == "apk":
        for path in (source, restored):
            signed = capture([*apksigner, "verify", "--verbose", path])
            require(signed.returncode == 0, f"APK signature verification failed for {path.name}")
        result["android_signature_verified"] = True
    else:
        result["ios_package"] = inspect_iphoneos_package(restored)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--samples", type=Path, required=True)
    parser.add_argument("--age", type=Path, required=True)
    parser.add_argument("--rea-entry", type=Path, required=True)
    parser.add_argument("--java", type=Path, required=True)
    parser.add_argument("--apksigner", type=Path, required=True, help="Path to Android SDK lib/apksigner.jar")
    parser.add_argument("--transfer", type=Path, help="Use this installed Vemo Shield console command")
    parser.add_argument("--summary", type=Path, required=True)
    args = parser.parse_args()
    age = args.age.resolve()
    keygen = age.with_name("age-keygen.exe" if os.name == "nt" else "age-keygen")
    rea = ["node", args.rea_entry.resolve()]
    cli = [args.transfer.resolve()] if args.transfer else [sys.executable, "-m", "shield.transfer"]
    cli.extend(["--age", age])
    age_version = capture([age, "--version"]).stdout.decode("ascii").strip()
    rea_version = capture([*rea, "--version"]).stdout.decode("ascii").strip()
    require(age_version == "v1.4.0" and rea_version == "7.0.0", "Unexpected benchmark tool versions")
    summary = args.summary.resolve()
    summary.parent.mkdir(parents=True, exist_ok=True)
    apksigner = [args.java.resolve(), "-jar", args.apksigner.resolve()]
    with TemporaryDirectory(prefix="transfer-", dir=args.samples.resolve().parent) as temporary:
        scratch = Path(temporary)
        tests = [verify_sample(sample, args.samples.resolve() / sample["file"], scratch / sample["format"],
                               age, keygen, cli, rea, apksigner) for sample in SAMPLES]
    summary.write_text(json.dumps({"age_version": age_version, "rea_version": rea_version,
                                   "platform": sys.platform, "samples": tests}, indent=2) + "\n", encoding="utf-8")
    print(f"Verified APK and IPA delivery. Summary: {summary}")


if __name__ == "__main__":
    main()

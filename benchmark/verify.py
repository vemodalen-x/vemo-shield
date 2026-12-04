"""Compare Vemo Shield and REA results on the generated benchmark fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys

from build_fixtures import BASE, PRIVATE


ASSET_PREFIXES = {".apk": "assets/", ".aab": "base/assets/", ".ipa": "Payload/ShieldFixture.app/assets/"}


def run(command, evidence_path):
    """Keep the raw tool output locally and return the observed exit code and JSON."""
    result = subprocess.run(command, cwd=BASE.parent, capture_output=True, encoding="utf-8", timeout=90)
    evidence_path.write_text(result.stdout, encoding="utf-8")
    if not result.stdout.strip():
        raise RuntimeError(f"{evidence_path.name} exited {result.returncode}: {result.stderr.strip()}")
    return result.returncode, json.loads(result.stdout)


def require(condition, message):
    """Fail verification regardless of Python optimization settings."""
    if not condition:
        raise RuntimeError(message)


def verify_artifact(artifact, rea, evidence_dir):
    """Compare the full container inventory and release audit for one fixture."""
    sha256 = hashlib.sha256(artifact.read_bytes()).hexdigest()
    baseline = artifact.stem == "baseline"
    prefix = ASSET_PREFIXES[artifact.suffix]
    private_paths = {prefix + name for name in PRIVATE}
    expected = private_paths if baseline else set()

    audit_cli = [sys.executable, "-m", "shield.mobile", str(artifact), "--fail-on-warning", "--deny-path", "*internal/*"]
    audit_exit, audit = run(audit_cli, evidence_dir / f"{artifact.name}.shield.json")
    require(audit_exit == int(baseline), f"Wrong release-gate status for {artifact.name}")
    require(audit["sha256"] == sha256 and audit["coverage"]["complete"], f"Incomplete audit for {artifact.name}")
    categories = {(item["code"], item["member"]) for item in audit["findings"]}
    expected_categories = set()
    if baseline:
        expected_categories = {("denied-path", member) for member in expected}
        expected_categories.add(("model-asset", prefix + "internal/model.dat"))
        expected_categories.add(("embedded-credential", prefix + "internal/config.dat"))
    require(categories == expected_categories, f"Unexpected scanner findings for {artifact.name}")

    inspect = [*rea, "inspect-artifact", str(artifact), "--json", "--no-retain"]
    rea_exit, evidence = run(inspect, evidence_dir / f"{artifact.name}.inspect-artifact.json")
    require(rea_exit == 0, f"REA inspection failed for {artifact.name}")
    require(evidence["subject"]["identity"]["sha256"] == sha256, f"Wrong REA artifact for {artifact.name}")
    inventory, = (step["evidence"] for step in evidence["normalized_result"]["substeps"]
                  if step["operation"] == "inventory_artifact" and step["status"] == "completed")
    facts = inventory["normalized_result"]
    require(facts["coverage"] == {"scope": "container-entries", "status": "complete"},
            f"Partial REA inventory for {artifact.name}")
    paths = {entry["logical_path"] for entry in facts["occurrences"]}
    require(paths & private_paths == expected and prefix + "display.txt" in paths,
            f"Unexpected REA asset visibility for {artifact.name}")
    summary = {
        "artifact": artifact.name,
        "sha256": sha256,
        "shield_exit_code": audit_exit,
        "shield_findings": audit["findings"],
        "shield_coverage": audit["coverage"],
        "rea_inventory": {
            "exit_code": rea_exit,
            "evidence_id": inventory["evidence_id"],
            "coverage": facts["coverage"],
            "listed_control_assets": sorted(paths & private_paths),
            "listed_public_asset": prefix + "display.txt" in paths,
        },
    }
    if artifact.suffix == ".apk":
        probe = [*rea, "inspect-android-package", str(artifact), "--json", "--no-retain"]
        exit_code, android = run(probe, evidence_dir / f"{artifact.name}.inspect-android-package.json")
        require(exit_code == 0, f"REA Android metadata probe failed for {artifact.name}")
        require(android["subject"]["identity"]["sha256"] == sha256, f"Wrong APK metadata for {artifact.name}")
        facts = android["normalized_result"]
        require(facts["package_name"] == "dev.vemodalen.shieldfixture", f"Unknown APK identity for {artifact.name}")
        summary["rea_android_package"] = {
            "exit_code": exit_code,
            "evidence_id": android["evidence_id"],
            "provider": android["provider"],
            "package_name": facts["package_name"],
            "class_count": facts["class_count"],
            "target_sdk": facts["target_sdk"],
        }
        probe = [*rea, "search-android-classes", str(artifact), "MainActivity", "--json", "--no-retain"]
        exit_code, classes = run(probe, evidence_dir / f"{artifact.name}.search-android-classes.json")
        require(exit_code == 0 and classes["subject"]["identity"]["sha256"] == sha256,
                f"REA class probe failed for {artifact.name}")
        result = classes["normalized_result"]
        require(result["coverage"] == "complete" and result["matches"] == ["dev.vemodalen.shieldfixture.MainActivity"],
                f"Expected launcher class was not visible for {artifact.name}")
        summary["rea_android_launcher"] = {"exit_code": exit_code, "evidence_id": classes["evidence_id"],
                                           "matches": result["matches"], "coverage": result["coverage"]}
    return summary


def verify_gate(artifacts, samples, evidence_dir):
    """Run clean and mixed release batches and verify each package's report identity."""
    digests = {sample["artifact"]: sample["sha256"] for sample in samples}
    batches = (("protected", [path for path in artifacts if path.stem == "protected"], 0), ("mixed", artifacts, 1))
    evidence = {}
    for name, paths, expected_exit in batches:
        command = [sys.executable, "-m", "shield.release", "--policy", str(BASE / "release-policy.json"),
                   *map(str, paths)]
        exit_code, report = run(command, evidence_dir / f"batch-{name}.json")
        require(exit_code == expected_exit, f"Unexpected status for {name} release batch")
        require(len(report["artifacts"]) == len(paths), f"Missing package results for {name} release batch")
        statuses = {}
        for path, result in zip(paths, report["artifacts"], strict=True):
            expected_status = "blocked" if path.stem == "baseline" else "pass"
            require(Path(result["artifact"]).name == path.name and result["sha256"] == digests[path.name],
                    f"Wrong gate report identity for {path.name}")
            require(result["status"] == expected_status, f"Wrong gate result for {path.name}")
            statuses[path.name] = result["status"]
        evidence[name] = {"exit_code": exit_code, "policy_sha256": report["policy_sha256"], "artifacts": statuses}
    return evidence


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rea-entry", type=Path, required=True, help="Path to the pinned REA package scripts/rea.mjs")
    parser.add_argument("--fixtures", type=Path, default=BASE / "out")
    parser.add_argument("--summary", type=Path, default=BASE / "out" / "results.json")
    parser.add_argument("--include-aab", action="store_true", help="Also require and inspect both AAB fixtures")
    args = parser.parse_args()
    rea = ["node", str(args.rea_entry.resolve())]
    version = subprocess.check_output([*rea, "--version"], text=True).strip()
    require(version == "7.0.0", f"Expected REA 7.0.0, got {version}")
    extensions = ("apk", "aab", "ipa") if args.include_aab else ("apk", "ipa")
    artifacts = [args.fixtures.resolve() / f"{variant}.{extension}"
                 for extension in extensions for variant in ("baseline", "protected")]
    evidence_dir = args.fixtures.resolve() / "evidence"
    evidence_dir.mkdir(exist_ok=True)
    samples = [verify_artifact(artifact, rea, evidence_dir) for artifact in artifacts]
    android = "signed Android APKs and unsigned AABs" if args.include_aab else "signed Android APKs"
    summary = {
        "rea_version": version,
        "node_version": subprocess.check_output(["node", "--version"], text=True).strip(),
        "platform": sys.platform,
        "scope": f"Synthetic {android}, plus unsigned IPA-shaped resource archives",
        "samples": samples,
        "release_gate_batches": verify_gate(artifacts, samples, evidence_dir),
    }
    args.summary.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(artifacts)} artifacts. Summary: {args.summary}")


if __name__ == "__main__":
    main()

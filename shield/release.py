"""Apply one versioned release policy to a batch of mobile packages."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import json
from pathlib import Path
import re

from . import __version__
from .output import pending_output
from .mobile import (
    DEFAULT_MEMBER_BYTES, DEFAULT_NESTED_BYTES, DEFAULT_NESTED_DEPTH, DEFAULT_TOTAL_BYTES, NESTED_SEPARATOR,
    PACKAGE_READ_ERRORS, Report, ScanLimits, audit, safe_member_name,
)


POLICY_FIELDS = {
    "schema_version", "deny_paths", "approved_models", "max_member_bytes", "max_total_bytes",
    "max_nested_depth", "max_nested_bytes",
}
SHA256 = re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class Policy:
    sha256: str
    deny_paths: tuple[str, ...]
    approved_models: dict[str, str]
    max_member_bytes: int
    max_total_bytes: int
    max_nested_depth: int = DEFAULT_NESTED_DEPTH
    max_nested_bytes: int = DEFAULT_NESTED_BYTES


def unique_fields(items: list[tuple[str, object]]) -> dict[str, object]:
    """Reject duplicate JSON fields, including duplicate model approvals."""
    result = dict(items)
    if len(result) != len(items):
        raise ValueError("Policy contains a duplicate field")
    return result


def approved_path(member: str) -> bool:
    """Check every archive-local component of an exact approval path."""
    return all(safe_member_name(part) and not part.endswith("/") for part in member.split(NESTED_SEPARATOR))


def load_policy(path: Path) -> Policy:
    """Validate a JSON policy before scanning artifacts and hash its original bytes."""
    raw = path.read_bytes()
    config = json.loads(raw.decode("utf-8-sig"), object_pairs_hook=unique_fields)
    if not isinstance(config, dict):
        raise ValueError("Policy must be a JSON object")
    unexpected = config.keys() - POLICY_FIELDS
    if unexpected:
        raise ValueError(f"Unknown policy fields: {', '.join(sorted(unexpected))}")
    version = config.get("schema_version")
    if type(version) is not int or version != 1:
        raise ValueError("Policy schema_version must be 1")

    deny_paths = config.get("deny_paths", [])
    if not isinstance(deny_paths, list) or any(not isinstance(glob, str) or not glob.strip() for glob in deny_paths):
        raise ValueError("deny_paths must be an array of nonempty glob strings")

    models = config.get("approved_models", {})
    if not isinstance(models, dict) or any(
        not approved_path(member) or not isinstance(digest, str) or not SHA256.fullmatch(digest)
        for member, digest in models.items()
    ):
        raise ValueError("approved_models must map exact member file paths to lowercase SHA-256 digests")

    limits = ScanLimits(
        max_member_bytes=config.get("max_member_bytes", DEFAULT_MEMBER_BYTES),
        max_total_bytes=config.get("max_total_bytes", DEFAULT_TOTAL_BYTES),
        max_nested_depth=config.get("max_nested_depth", DEFAULT_NESTED_DEPTH),
        max_nested_bytes=config.get("max_nested_bytes", DEFAULT_NESTED_BYTES),
    )
    return Policy(hashlib.sha256(raw).hexdigest(), tuple(deny_paths), models,
                  limits.max_member_bytes, limits.max_total_bytes, limits.max_nested_depth, limits.max_nested_bytes)


def evaluate(path: Path, policy: Policy) -> dict:
    """Decide one artifact and allow only complete model bytes pinned by policy."""
    try:
        report = audit(path, max_member_bytes=policy.max_member_bytes, max_total_bytes=policy.max_total_bytes,
                       max_nested_depth=policy.max_nested_depth, max_nested_bytes=policy.max_nested_bytes,
                       denied_paths=policy.deny_paths)
    except PACKAGE_READ_ERRORS as error:
        return {"artifact": str(path), "status": "error", "error": str(error)}

    return decide(path, report, policy)


def decide(path: Path, report: Report, policy: Policy) -> dict:
    """Apply model exceptions consistently at build time and after authenticated recovery."""
    payload = report.payload()
    for finding in payload["findings"]:
        observed = report.model_digests.get(finding["member"]) if finding["code"] == "model-asset" else None
        approved = observed is not None and observed == policy.approved_models.get(finding["member"])
        finding["decision"] = "approved-model" if approved else "block"
        if observed is not None:
            finding["member_sha256"] = observed
    blocked = not report.coverage.complete or any(item["decision"] == "block" for item in payload["findings"])
    return {"artifact": str(path), "status": "blocked" if blocked else "pass", **payload}


def discover(directory: Path) -> list[Path]:
    """Select only direct build outputs. Reject missing and ambiguous inputs."""
    packages = sorted((path for path in directory.iterdir() if path.suffix.lower() in {".apk", ".aab", ".ipa"}),
                      key=lambda path: path.name)
    if not packages:
        raise ValueError(f"No APK, AAB or IPA found directly in {directory}")
    for path in packages:
        if path.is_symlink() or not path.is_file():
            raise ValueError(f"Expected a regular build artifact: {path}")
    return packages


def batch(args: argparse.Namespace) -> dict:
    """Compute a JSON result even when a build failed to export its packages."""
    error = {"schema_version": 1, "status": "error", "artifacts": []}
    try:
        policy = load_policy(args.policy)
    except (OSError, ValueError, RecursionError) as exc:
        return {**error, "policy_error": str(exc)}
    packages = list(args.packages)
    try:
        for directory in args.artifact_dir:
            packages.extend(discover(directory))
        if not packages:
            raise ValueError("Supply package paths or --artifact-dir")
    except (OSError, ValueError) as exc:
        return {**error, "policy_sha256": policy.sha256, "input_error": str(exc)}
    artifacts = [evaluate(path, policy) for path in packages]
    status = max((item["status"] for item in artifacts), key=PRIORITIES.__getitem__)
    return {"schema_version": 1, "policy_sha256": policy.sha256, "status": status, "artifacts": artifacts}


PRIORITIES = {"pass": 0, "blocked": 1, "error": 2}


def main(argv: list[str] | None = None) -> int:
    """Emit one JSON report. Input errors outrank policy blocks in the exit code."""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"Vemo Shield {__version__}")
    parser.add_argument("--policy", required=True, type=Path, help="Versioned release policy in JSON")
    parser.add_argument("packages", nargs="*", type=Path, help="APK, AAB and IPA files to check")
    parser.add_argument("--artifact-dir", type=Path, action="append", default=[], help="Scan direct build outputs")
    parser.add_argument("--report", type=Path, help="Also save JSON to a new file")
    args = parser.parse_args(argv)
    payload = batch(args)
    if args.report:
        try:
            with pending_output(args.report) as output:
                output.write((json.dumps(payload, indent=2) + "\n").encode("utf-8"))
        except (OSError, ValueError) as exc:
            payload.update(status="error", report_error=str(exc))
    print(json.dumps(payload, indent=2, ensure_ascii=True))
    return PRIORITIES[payload["status"]]


if __name__ == "__main__":
    raise SystemExit(main())

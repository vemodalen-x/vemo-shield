import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from shield.release import main


MODEL_PATH = "assets/model.tflite"
MODEL = b"synthetic fixture model"
APPROVAL = {MODEL_PATH: hashlib.sha256(MODEL).hexdigest()}


class ReleaseGateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def package(self, filename, entries=None):
        package = self.root / filename
        manifests = {
            ".apk": {"AndroidManifest.xml": b"manifest"},
            ".aab": {"BundleConfig.pb": b"", "base/manifest/AndroidManifest.xml": b"manifest"},
            ".ipa": {"Payload/Example.app/Info.plist": b"plist"},
        }
        with zipfile.ZipFile(package, "w") as archive:
            for member, data in (manifests[package.suffix] | (entries or {})).items():
                archive.writestr(member, data)
        return package

    def policy(self, **rules):
        path = self.root / "policy.json"
        path.write_text(json.dumps({"schema_version": 1, **rules}), encoding="utf-8")
        return path

    def gate(self, policy, *packages):
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            code = main(["--policy", str(policy), *map(str, packages)])
        return code, json.loads(output.getvalue())

    def test_build_discovery_is_sorted_explicit_and_create_only(self):
        policy = self.policy()
        self.package("z.ipa")
        self.package("a.apk", {"mapping.txt": b"debug"})
        nested = self.root / "older"
        nested.mkdir()
        self.package("older/stale.aab")
        path = self.root / "report.json"
        args = ("--artifact-dir", self.root, "--report", path)
        code, report = self.gate(policy, *args)
        self.assertEqual(code, 1)
        self.assertEqual([Path(item["artifact"]).name for item in report["artifacts"]], ["a.apk", "z.ipa"])
        self.assertEqual(json.loads(path.read_bytes()), report)
        code, second = self.gate(policy, *args)
        self.assertEqual(code, 2)
        self.assertIn("report_error", second)
        self.assertEqual(json.loads(path.read_bytes()), report)

    def test_empty_missing_or_invalid_build_output_fails_even_with_other_inputs(self):
        policy = self.policy()
        empty = self.root / "empty"
        empty.mkdir()
        (self.root / "broken.apk").mkdir()
        valid = self.package("valid.aab")
        for directory in (empty, empty / "missing", self.root):
            code, result = self.gate(policy, valid, "--artifact-dir", directory)
            self.assertEqual(code, 2)
            self.assertIn("input_error", result)
        self.assertEqual(self.gate(policy)[0], 2)

    def test_batch_collects_all_results_and_prioritizes_input_errors(self):
        clean = self.package("clean.apk")
        blocked = self.package("blocked.aab", {"base/assets/internal/settings.txt": b"example"})
        policy = self.policy(deny_paths=["*internal/*"])
        missing = self.root / "missing.ipa"
        code, report = self.gate(policy, missing, blocked, clean)
        self.assertEqual((code, report["status"]), (2, "error"))
        self.assertEqual([entry["status"] for entry in report["artifacts"]], ["error", "blocked", "pass"])
        self.assertEqual(report["policy_sha256"], hashlib.sha256(policy.read_bytes()).hexdigest())
        self.assertEqual(report["artifacts"][1]["sha256"], hashlib.sha256(blocked.read_bytes()).hexdigest())
        self.assertEqual((self.gate(policy, blocked, clean)[0], self.gate(policy, clean)[0]), (1, 0))

    def test_approval_requires_exact_path_and_model_digest(self):
        original = self.package("approved.apk", {MODEL_PATH: MODEL})
        changed = self.package("changed.apk", {MODEL_PATH: MODEL + b"2"})
        moved = self.package("moved.apk", {"assets/other.tflite": MODEL})
        code, report = self.gate(self.policy(approved_models=APPROVAL), original, changed, moved)
        self.assertEqual(code, 1)
        self.assertEqual([entry["status"] for entry in report["artifacts"]], ["pass", "blocked", "blocked"])
        approval = report["artifacts"][0]["findings"][0]
        self.assertEqual((approval["decision"], approval["member_sha256"]), ("approved-model", APPROVAL[MODEL_PATH]))

    def test_model_approval_does_not_waive_other_findings(self):
        marker = b'api_key="synthetic_model_fixture_1234"'
        path = self.package("credential.apk", {MODEL_PATH: marker})
        policy = self.policy(approved_models={MODEL_PATH: hashlib.sha256(marker).hexdigest()},
                             deny_paths=["ASSETS/*"])
        code, report = self.gate(policy, path)
        self.assertEqual(code, 1)
        self.assertEqual({item["code"]: item["decision"] for item in report["artifacts"][0]["findings"]},
                         {"denied-path": "block", "model-asset": "approved-model", "embedded-credential": "block"})
        self.assertNotIn(marker.decode(), json.dumps(report))

    def test_unread_tail_prevents_model_approval(self):
        path = self.package("budget.apk", {MODEL_PATH: MODEL})
        code, report = self.gate(self.policy(approved_models=APPROVAL, max_member_bytes=8), path)
        self.assertEqual(code, 1)
        result = report["artifacts"][0]
        self.assertFalse(result["coverage"]["complete"])
        finding, = [item for item in result["findings"] if item["code"] == "model-asset"]
        self.assertEqual(finding["decision"], "block")
        self.assertNotIn("member_sha256", finding)

    def test_nested_model_approval_requires_exact_scope_and_full_scan(self):
        nested = io.BytesIO()
        with zipfile.ZipFile(nested, "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(MODEL_PATH, MODEL)
        package = self.package("nested.apk", {"assets/models.zip": nested.getvalue()})
        approval = {"assets/models.zip!/" + MODEL_PATH: APPROVAL[MODEL_PATH]}
        code, report = self.gate(self.policy(approved_models=approval), package)
        self.assertEqual(code, 0)
        self.assertTrue(report["artifacts"][0]["coverage"]["complete"])
        self.assertEqual(report["artifacts"][0]["findings"][0]["decision"], "approved-model")
        code, report = self.gate(self.policy(approved_models=approval, max_nested_depth=0), package)
        self.assertEqual(code, 1)
        self.assertEqual(report["artifacts"][0]["findings"][0]["code"], "nested-archive")

    def test_invalid_policy_fails_before_reading_packages(self):
        invalid = (
            '{"schema_version":1,"deny_paths":[],"deny_paths":[]}',
            '{"schema_version":2}',
            '{"schema_version":true}',
            '{"schema_version":1,"misspelled_field":[]}',
            '{"schema_version":1,"max_total_bytes":false}',
            '{"schema_version":1,"max_nested_bytes":0}',
            '{"schema_version":1,"max_nested_depth":false}',
            '{"schema_version":1,"max_nested_depth":9}',
            '{"schema_version":1,"approved_models":{"assets/demo.tflite":"not-a-hash"}}',
            '{"schema_version":1,"deny_paths":[""]}',
        )
        policy = self.root / "invalid.json"
        for text in invalid:
            with self.subTest(policy=text), patch("shield.release.audit") as audit:
                policy.write_text(text, encoding="utf-8")
                code, report = self.gate(policy, self.root / "input.apk")
                self.assertEqual((code, report["status"], report["artifacts"]), (2, "error", []))
                self.assertIn("policy_error", report)
                audit.assert_not_called()


if __name__ == "__main__":
    unittest.main()

import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from shield.mobile import audit, main


class MobileAuditTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)

    def package(self, name, contents):
        path = self.root / name
        layout = {
            ".apk": [("AndroidManifest.xml", b"manifest")],
            ".aab": [("BundleConfig.pb", b""), ("base/manifest/AndroidManifest.xml", b"manifest")],
            ".ipa": [("Payload/Example.app/Info.plist", b"plist")],
        }
        with zipfile.ZipFile(path, "w") as archive:
            for member, data in layout[path.suffix] + contents:
                archive.writestr(member, data)
        return path

    def test_clean_layouts(self):
        for extension in ("apk", "aab", "ipa"):
            with self.subTest(extension=extension):
                path = self.package(f"clean.{extension}", [("assets/public.txt", b"hello")])
                report = audit(path)
                self.assertEqual(report.format, extension.upper())
                self.assertEqual(report.findings, [])
                self.assertTrue(report.coverage.complete)
                self.assertEqual(len(report.sha256), 64)

    def test_model_signatures_and_coreml_paths(self):
        header = b'{"tensor":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'
        path = self.package("models.apk", [
            ("assets/flat.data", b"\x10\x00\x00\x00TFL3"),
            ("assets/gguf.data", b"GGUF\x03\x00\x00\x00"),
            ("assets/safe.data", len(header).to_bytes(8, "little") + header + b"\x01"),
            ("assets/Foo.mlmodelc/weights/weight.bin", b""),
            ("assets/image.bin", b"unrelated"),
        ])
        self.assertEqual([f.member for f in audit(path).findings], [
            "assets/flat.data", "assets/gguf.data", "assets/safe.data", "assets/Foo.mlmodelc/weights/weight.bin",
        ])

    def test_cli_blocks_and_redacts_credentials(self):
        marker = "synthetic_fixture_0123456789"
        path = self.package("fixture.ipa", [
            ("Payload/Example.app/assets/client.blob", b'\0api_key="' + marker.encode() + b'"'),
            ("Payload/Example.app/assets/other.blob", "-----BEGIN PRIVATE KEY-----".encode("utf-16")),
            ("Payload/Example.app/app.js.map", b"{}"),
        ])
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            self.assertEqual(main([str(path), "--fail-on-warning"]), 1)
        self.assertNotIn(marker, output.getvalue())
        self.assertEqual({f["code"] for f in json.loads(output.getvalue())["findings"]},
                         {"embedded-credential", "private-key", "debug-artifact"})

    def test_path_policy_matches_case_insensitively(self):
        path = self.package("fixture.aab", [("feature/assets/Internal/rules.json", b"{}")])
        report = audit(path, denied_paths=("*/assets/internal/*",))
        self.assertEqual([f.code for f in report.findings], ["denied-path"])

    def test_partial_and_total_budget(self):
        path = self.package("fixture.apk", [("assets/big.bin", b"a" * 24), ("assets/later.bin", b"later")])
        report = audit(path, max_member_bytes=8, max_total_bytes=16)
        self.assertEqual((report.coverage.fully_read, report.coverage.partially_read, report.coverage.skipped), (1, 1, 1))
        self.assertEqual(report.coverage.bytes_read, 16)
        self.assertFalse(report.coverage.complete)
        self.assertEqual([f.code for f in report.findings], ["partial-member", "scan-budget"])

    def test_ambiguous_entries_and_nested_archive(self):
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", UserWarning)
            path = self.package("fixture.apk", [
                ("assets/dupe", b"one"), ("assets/dupe", b"two"),
                ("../outside", b"never extracted"), ("assets/nested.blob", b"PK\x05\x06"),
            ])
        report = audit(path)
        self.assertFalse(report.coverage.complete)
        self.assertEqual([f.code for f in report.findings], ["duplicate-member", "unsafe-member", "nested-archive"])

    def test_corrupt_member_is_incomplete(self):
        path = self.package("fixture.apk", [("assets/resource", b"crc-test-bytes")])
        path.write_bytes(path.read_bytes().replace(b"crc-test-bytes", b"changed--bytes"))
        report = audit(path)
        self.assertFalse(report.coverage.complete)
        self.assertEqual([f.code for f in report.findings], ["unreadable-member"])

    def test_invalid_input_returns_two(self):
        path = self.root / "fake.ipa"
        path.write_bytes(b"invalid archive")
        with patch("sys.stderr", new_callable=io.StringIO) as output:
            self.assertEqual(main([str(path)]), 2)
        self.assertIn("error", json.loads(output.getvalue()))


if __name__ == "__main__":
    unittest.main()

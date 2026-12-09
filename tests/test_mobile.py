import gzip
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import warnings
import zipfile

from shield.mobile import MODEL_HEADER_BYTES, STREAM_CHUNK_BYTES, audit, main


def nested_zip(contents):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in contents:
            archive.writestr(name, data)
    return buffer.getvalue()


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

    def test_bom_does_not_hide_raw_markers(self):
        content = b"\xff\xfe" + b" " * (MODEL_HEADER_BYTES - 10) + b"api_key=synthetic_fixture_0123456789"
        report = audit(self.package("mixed.apk", [("blob", content)]))
        self.assertEqual([f.code for f in report.findings], ["embedded-credential"])

    def test_directory_payload_and_unicode_collision_block(self):
        report = audit(self.package("ambiguous.ipa", [
            ("data/", b"hidden"), ("bad//", b""), ("caf\u00e9", b"first"), ("cafe\u0301", b"second"),
        ]))
        self.assertFalse(report.coverage.complete)
        self.assertEqual([f.code for f in report.findings], ["unsafe-member", "unsafe-member", "duplicate-member"])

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

    def test_nested_zip_preserves_inner_evidence_and_allows_clean_members(self):
        clean = self.package("clean.apk", [("assets/resources.bin", nested_zip([("public.txt", b"hello")]))])
        report = audit(clean)
        self.assertTrue(report.coverage.complete)
        self.assertEqual((report.coverage.nested_archives_scanned, report.findings), (1, []))

        marker = b'synthetic_nested_value_0123456789'
        nested = nested_zip([("config/settings.txt", b'api_key="' + marker + b'"')])
        exposed = self.package("exposed.apk", [("assets/resources.jar", nested)])
        report = audit(exposed, denied_paths=("assets/resources.jar!/config/*",))
        self.assertTrue(report.coverage.complete)
        self.assertEqual([(item.code, item.member) for item in report.findings], [
            ("denied-path", "assets/resources.jar!/config/settings.txt"),
            ("embedded-credential", "assets/resources.jar!/config/settings.txt"),
        ])
        self.assertNotIn(marker.decode(), json.dumps(report.payload()))

    def test_nested_limits_report_precise_coverage_gaps(self):
        inner = nested_zip([("public.txt", b"hello")])
        outer = nested_zip([("inner.jar", inner)])
        path = self.package("fixture.apk", [("assets/outer.zip", outer)])
        self.assertTrue(audit(path, max_nested_depth=2).coverage.complete)
        for kwargs, location, detail in (
            ({"max_nested_depth": 1}, "assets/outer.zip!/inner.jar", "depth"),
            ({"max_nested_bytes": len(outer) - 1}, "assets/outer.zip", "size limit"),
            ({"max_member_bytes": len(outer) - 1}, "assets/outer.zip", "not fully read"),
        ):
            with self.subTest(kwargs=kwargs):
                report = audit(path, **kwargs)
                self.assertFalse(report.coverage.complete)
                finding, = [item for item in report.findings if item.code == "nested-archive"]
                self.assertEqual(finding.member, location)
                self.assertIn(detail, finding.detail)

    def test_nested_inventory_and_uncompressed_bytes_share_package_budgets(self):
        child = nested_zip([("sample.txt", b"hello")])
        path = self.package("fixture.apk", [("assets/child.zip", child)])
        with patch("shield.mobile.MAX_ENTRIES", 2):
            report = audit(path)
        self.assertFalse(report.coverage.complete)
        self.assertIn("entry inventory limit", report.findings[0].detail)
        limited = audit(path, max_total_bytes=8 + len(child) + 3)
        self.assertFalse(limited.coverage.complete)
        self.assertEqual(limited.coverage.bytes_read, 8 + len(child) + 3)
        self.assertEqual(limited.findings[0].member, "assets/child.zip!/sample.txt")
        self.assertIn("3 of 5", limited.findings[0].detail)

    def test_unsupported_nested_format_leaves_coverage_incomplete(self):
        path = self.package("fixture.apk", [("assets/sample.gz", gzip.compress(b"public text"))])
        report = audit(path)
        self.assertFalse(report.coverage.complete)
        finding, = report.findings
        self.assertEqual((finding.code, finding.member), ("nested-archive", "assets/sample.gz"))
        self.assertIn("unsupported", finding.detail)

    def test_streamed_markers_and_model_digest_across_chunk_boundaries(self):
        marker = b'api_key="synthetic_chunk_fixture_0123456789"'
        marker_split = b"\0" * (MODEL_HEADER_BYTES - 4) + marker
        word_continues = b"a" * (MODEL_HEADER_BYTES - 4) + marker
        utf16_split = ("\0" * ((MODEL_HEADER_BYTES - 2) // 2 - 4) + "-----BEGIN RSA PRIVATE KEY-----").encode("utf-16")
        model = b"GGUF" + bytes(MODEL_HEADER_BYTES + STREAM_CHUNK_BYTES)
        path = self.package("fixture.apk", [
            ("assets/config.bin", marker_split),
            ("assets/unrelated.bin", word_continues),
            ("assets/utf16.bin", utf16_split),
            ("assets/model.dat", model),
        ])
        report = audit(path)
        self.assertTrue(report.coverage.complete)
        self.assertEqual([(f.code, f.member) for f in report.findings], [
            ("embedded-credential", "assets/config.bin"), ("private-key", "assets/utf16.bin"),
            ("model-asset", "assets/model.dat"),
        ])
        self.assertEqual(report.model_digests, {"assets/model.dat": hashlib.sha256(model).hexdigest()})

    def test_literal_nested_separator_makes_a_member_name_ambiguous(self):
        path = self.package("fixture.apk", [("assets/outer.zip!/model.tflite", b"placeholder")])
        report = audit(path)
        self.assertFalse(report.coverage.complete)
        self.assertEqual([item.code for item in report.findings], ["unsafe-member"])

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
        self.assertEqual(report.findings[-1].detail, "Nested ZIP could not be opened")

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

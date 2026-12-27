import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from shield.transfer import AGE_HEADER, main, pending_output, resolve_age, restore, seal


class OutputTests(unittest.TestCase):
    def test_implicit_age_lookup_uses_only_absolute_path_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / ("age.exe" if os.name == "nt" else "age")
            file.touch()
            file.chmod(0o755)
            with patch("shield.transfer.os.get_exec_path", return_value=["", ".", "relative/bin"]):
                self.assertIsNone(resolve_age("age"))
                self.assertEqual(resolve_age(str(file)), str(file))
            with patch("shield.transfer.os.get_exec_path", return_value=[".", directory]):
                self.assertEqual(resolve_age("age"), str(file))

    def test_failed_backend_never_stages_plaintext_in_destination_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            envelope = root / "fixture.age"
            envelope.write_bytes(AGE_HEADER)

            def unsuccessful_backend(command, *, input, stdout, stderr, creationflags):
                stdout.write(b"partial simulated output")
                self.assertEqual(list(root.iterdir()), [envelope])
                return subprocess.CompletedProcess(command, 1)

            with patch("shield.transfer.native_identity", return_value=b"test identity"), patch(
                "shield.transfer.subprocess.run", side_effect=unsuccessful_backend
            ):
                with self.assertRaisesRegex(ValueError, "authentication"):
                    restore("age", envelope, root / "restore.apk", root / "fixture.key", None)
            self.assertEqual(list(root.iterdir()), [envelope])

    def test_concurrent_output_does_not_replace_existing_file(self):
        with tempfile.TemporaryDirectory() as sandbox:
            path = Path(sandbox) / "package.age"
            with self.assertRaises(FileExistsError):
                with pending_output(path) as pending:
                    pending.write(b"encrypted draft")
                    path.write_bytes(b"concurrent writer")
            self.assertEqual(path.read_bytes(), b"concurrent writer")
            self.assertEqual(list(Path(sandbox).iterdir()), [path])


class TransferTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.age = os.environ.get("VEMO_SHIELD_TEST_AGE") or shutil.which("age")
        if cls.age is None:
            raise unittest.SkipTest("age 1.4 or later is required for native integration tests")
        cls.age = str(Path(cls.age).resolve())
        name = "age-keygen.exe" if os.name == "nt" else "age-keygen"
        cls.keygen = str(Path(cls.age).with_name(name))

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.identity, self.recipient = self.keypair("recipient")

    def keypair(self, name):
        path = self.root / f"{name}.key"
        subprocess.run([self.keygen, "-o", str(path)], check=True, capture_output=True)
        public = subprocess.check_output([self.keygen, "-y", str(path)], text=True).strip()
        return path, public

    def package(self, extension):
        path = self.root / ("original." + extension)
        layouts = {
            "apk": ["AndroidManifest.xml"],
            "aab": ["BundleConfig.pb", "base/manifest/AndroidManifest.xml"],
            "ipa": ["Payload/Example.app/Info.plist"],
        }
        with zipfile.ZipFile(path, "w") as archive:
            for name in layouts[extension]:
                archive.writestr(name, b"fixture manifest")
            archive.writestr("assets/public.dat", b"A" * 200_000)
        return path

    def run_transfer(self, *arguments):
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            code = main(["--age", self.age, *map(str, arguments)])
        return code, json.loads(output.getvalue())

    def test_installer_round_trip_and_interoperability(self):
        policy = self.root / "release-policy.json"
        policy.write_text('{"schema_version":1}', encoding="utf-8")
        for extension in ("apk", "aab", "ipa"):
            with self.subTest(format=extension):
                source = self.package(extension)
                encrypted = self.root / f"{extension}.age"
                recovered = self.root / f"recovered.{extension}"
                original = source.read_bytes()
                digest = hashlib.sha256(original).hexdigest()
                code, receipt = self.run_transfer("seal", source, encrypted, "--recipient", self.recipient,
                                                  "--policy", policy)
                self.assertEqual(code, 0, receipt)
                self.assertEqual(receipt["package_sha256"], digest)
                self.assertEqual(receipt["policy_sha256"], hashlib.sha256(policy.read_bytes()).hexdigest())
                self.assertTrue(encrypted.read_bytes().startswith(AGE_HEADER))
                self.assertEqual(receipt["envelope_sha256"], hashlib.sha256(encrypted.read_bytes()).hexdigest())
                code, receipt = self.run_transfer("open", encrypted, recovered, "--identity", self.identity,
                                                  "--expect-sha256", digest.upper())
                self.assertEqual(code, 0, receipt)
                self.assertEqual(recovered.read_bytes(), original)
                outside = subprocess.check_output([self.age, "-d", "-i", str(self.identity), str(encrypted)])
                self.assertEqual(outside, original)

    def test_wrong_key_tamper_truncation_and_wrong_hash_leave_no_files(self):
        source = self.package("apk")
        encrypted = self.root / "sealed.age"
        code, receipt = self.run_transfer("seal", source, encrypted, "--recipient", self.recipient)
        self.assertEqual(code, 0, receipt)
        wrong_key, _ = self.keypair("wrong")
        data = encrypted.read_bytes()
        tampered = self.root / "tampered.age"
        tampered.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        truncated = self.root / "truncated.age"
        truncated.write_bytes(data[:-1])
        restored = self.root / "restored.apk"
        cases = [
            ("wrong key", encrypted, wrong_key, ()),
            ("tamper", tampered, self.identity, ()),
            ("truncation", truncated, self.identity, ()),
            ("hash mismatch", encrypted, self.identity, ("--expect-sha256", "0" * 64)),
        ]
        for case, envelope, key, extra in cases:
            with self.subTest(case=case):
                code, receipt = self.run_transfer("open", envelope, restored, "--identity", key, *extra)
                self.assertEqual((code, receipt["status"]), (2, "error"))
                self.assertFalse(restored.exists())
                self.assertEqual(list(self.root.glob(".vemo-shield-*")), [])

    def test_release_gate_blocks_and_digest_binds_encrypted_bytes(self):
        source = self.package("apk")
        encrypted = self.root / "sealed.age"
        policy = self.root / "release-policy.json"
        policy.write_text('{"schema_version":1,"deny_paths":["assets/*"]}', encoding="utf-8")
        code, receipt = self.run_transfer("seal", source, encrypted, "--recipient", self.recipient,
                                          "--policy", policy)
        self.assertEqual((code, receipt["status"]), (1, "blocked"))
        self.assertFalse(encrypted.exists())
        with self.assertRaisesRegex(ValueError, "do not match"):
            seal(self.age, source, encrypted, [self.recipient], "0" * 64)
        self.assertFalse(encrypted.exists())
        self.assertEqual(list(self.root.glob(".vemo-shield-*")), [])


if __name__ == "__main__":
    unittest.main()

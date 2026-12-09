import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from shield.delivery import copy_digest, main, MEMBERS


class DeliveryTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.age = os.environ.get("VEMO_SHIELD_TEST_AGE") or shutil.which("age")
        if not cls.age or not shutil.which("ssh-keygen"):
            raise unittest.SkipTest("age and OpenSSH required")

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.key = self.root / "publisher.key"
        self.public = self.root / "publisher.key.pub"
        self.identity = self.root / "recipient.key"
        self.ssh_pair(self.key)
        keygen = Path(self.age).with_name("age-keygen.exe" if os.name == "nt" else "age-keygen")
        subprocess.run([keygen, "-o", self.identity], capture_output=True, check=True)
        self.recipient = subprocess.check_output([keygen, "-y", self.identity], text=True).strip()
        self.source = self.root / "original.apk"
        with ZipFile(self.source, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
        self.bundle = self.root / "release.shield"
        self.policy = self.root / "policy.json"
        self.policy.write_bytes(b'{"schema_version":1}')
        self.common = ["--build-id", "demo/42", "--policy", self.policy]
        self.create = ["create", self.source, self.bundle, "--recipient", self.recipient,
                       "--sign-key", self.key, *self.common]
        self.verify = ["verify", self.bundle, "--trusted-key", self.public, *self.common]
        self.restored = self.root / "recovered.apk"
        self.open = ["open", self.bundle, self.restored, "--identity", self.identity, *self.verify[2:]]

    def ssh_pair(self, key):
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", key],
                       check=True, capture_output=True)

    def cli(self, *args, expected=0):
        with patch("sys.stdout", new_callable=io.StringIO) as output:
            status = main(["--age", str(self.age), *map(str, args)])
        data = json.loads(output.getvalue())
        self.assertEqual(status, expected, data)
        return data

    def test_recovery_checks_output_type_identity_build_and_existing_destination(self):
        self.cli(*self.create)
        self.cli(*self.open, "--identity", self.public, expected=2)
        self.cli(*self.open, "--build-id", "old", expected=2)
        self.assertFalse(self.restored.exists())
        other = self.root / "recovered.ipa"
        self.cli("open", self.bundle, other, *self.open[3:], expected=2)
        self.assertFalse(other.exists())
        self.assertEqual(self.cli(*self.open)["status"], "restored")
        self.assertEqual(self.restored.read_bytes(), self.source.read_bytes())
        self.restored.write_bytes(b"existing")
        self.cli(*self.open, expected=2)
        self.assertEqual(self.restored.read_bytes(), b"existing")

    def test_recipient_rechecks_even_when_signer_claims_clean(self):
        import hashlib
        with ZipFile(self.source, "a") as archive:
            archive.writestr("assets/mapping.txt", b"debug")
        false_pass = {"status": "pass", "sha256": hashlib.sha256(self.source.read_bytes()).hexdigest()}
        with patch("shield.delivery.evaluate", return_value=false_pass):
            self.cli(*self.create)
        self.cli(*self.verify)
        rejected = self.cli(*self.open, expected=1)
        self.assertEqual(rejected["audit"]["findings"][0]["code"], "debug-artifact")
        self.assertFalse(self.restored.exists())

    def test_sign_verify_and_no_overwrite(self):
        result = self.cli(*self.create)
        with ZipFile(self.bundle) as archive:
            self.assertEqual(set(archive.namelist()), MEMBERS)
            self.assertEqual(json.loads(archive.read("manifest.json")), result["manifest"])
        self.assertEqual(self.cli(*self.verify)["manifest"], result["manifest"])
        self.cli(*self.create, expected=2)
        self.assertEqual(self.cli(*self.verify)["status"], "verified")

    def test_wrong_key_build_policy_and_extra_trust_rejected(self):
        self.cli(*self.create)
        self.cli(*self.verify, "--build-id", "demo/43", expected=2)
        self.policy.write_bytes(self.policy.read_bytes() + b"\n")
        self.cli(*self.verify, expected=2)
        self.policy.write_bytes(self.policy.read_bytes().rstrip())
        self.ssh_pair(self.root / "other")
        self.cli(*self.verify, "--trusted-key", self.root / "other.pub", expected=2)
        self.public.write_bytes(self.public.read_bytes() * 2)
        self.cli(*self.verify, expected=2)

    def test_verify_needs_no_age_binary_or_ciphertext_copy(self):
        self.cli(*self.create)
        self.identity.unlink()
        with patch("shield.delivery.copy_digest", wraps=copy_digest) as digest:
            with patch("sys.stdout", new_callable=io.StringIO):
                self.assertEqual(main(["--age", "missing-age", *map(str, self.verify)]), 0)
            self.assertIsNone(digest.call_args.args[1])

    def test_trailer_and_oversized_directory_rejected_before_zip_parser(self):
        self.cli(*self.create)
        data = self.bundle.read_bytes()
        for broken in (data[:-1], data + b"trailing", data[:-10] + b"\xff" * 4 + data[-6:]):
            self.bundle.write_bytes(broken)
            with patch("shield.delivery.ZipFile") as parser:
                self.cli(*self.verify, expected=2)
                parser.assert_not_called()

    def test_tamper_each_layer_and_extra_entry(self):
        self.cli(*self.create)
        with ZipFile(self.bundle) as archive:
            original = {name: archive.read(name) for name in MEMBERS}
        for target in [*MEMBERS, "extra"]:
            with self.subTest(target=target):
                parts = original.copy()
                data = parts.get(target, b"x")
                parts[target] = bytes([data[0] ^ 1]) + data[1:]
                with ZipFile(self.bundle, "w") as archive:
                    for name, content in parts.items():
                        archive.writestr(name, content)
                self.cli(*self.verify, expected=2)
                with patch("shield.delivery.restore") as decrypt:
                    self.cli(*self.open, expected=2)
                    decrypt.assert_not_called()
                self.assertFalse(self.restored.exists())

    def test_blocked_input_and_mismatched_signing_pair_leave_no_bundle(self):
        self.ssh_pair(self.root / "other")
        self.public.write_bytes((self.root / "other.pub").read_bytes())
        self.cli(*self.create, expected=2)
        self.assertFalse(self.bundle.exists())
        with ZipFile(self.source, "a") as archive:
            archive.writestr("mapping.txt", b"debug")
        self.cli(*self.create, expected=1)
        self.assertFalse(self.bundle.exists())

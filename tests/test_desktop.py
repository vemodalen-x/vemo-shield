"""Exercise native desktop decisions without requiring a display server."""

from collections import deque
import json
import os
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch
from zipfile import ZipFile

from shield import __version__
from shield.desktop import Workspace, page


class DesktopTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.source = self.root / "测试 application.apk"
        with ZipFile(self.source, "w") as archive:
            archive.writestr("AndroidManifest.xml", b"manifest")
        self.choices = deque()
        self.app = Workspace(lambda *args: self.choices.popleft())

    def choose(self, role, path):
        self.choices.append(path)
        return self.app.request("pick", {"role": role})

    def test_assets_embedded_and_no_implicit_access(self):
        html = page()
        self.assertIn("v" + __version__, html)
        self.assertIn("default-src 'none'", html)
        self.assertIn("window.pywebview.api.request", html)
        self.assertNotIn("{{", html)
        self.assertEqual(self.app.request("audit", {"source": str(self.source)})["status"], "error")
        self.assertEqual(self.choose("package", None)["status"], "cancel")
        self.assertEqual(self.choose("policy", self.source)["status"], "error")

    def test_native_resource_dialog_workflow(self):
        resource = self.root / "demo.json"
        resource.write_bytes(b'{"message":"private_demo"}')
        self.choose("resource", resource)
        key, asset = self.root / "demo.key", self.root / "shield.vsa"
        self.choices.extend([None, key, asset])
        self.assertEqual(self.app.request("asset-key")["status"], "cancel")
        created = self.app.request("asset-key")
        self.assertEqual(created, {"status": "key-created", "name": key.name})
        receipt = self.app.request("protect")
        self.assertEqual(receipt["status"], "protected")
        self.assertNotIn(key.read_text().strip(), json.dumps(receipt))
        with ZipFile(self.source, "a") as archive:
            archive.write(asset, "assets/shield.vsa")
        self.choose("built", self.source)
        self.assertEqual(self.app.request("check-asset")["status"], "checked")
        with ZipFile(self.source, "a") as archive:
            archive.write(key, "accidental.key")
        self.assertEqual(self.app.request("check-asset")["status"], "error")

    def test_policy_and_history_export_fail_closed(self):
        self.choose("package", self.source)
        first = self.app.request("audit")
        self.assertEqual(first["status"], "pass")
        self.assertEqual(first["artifact"], self.source.name)
        policy = self.root / "rules.json"
        policy.write_bytes(b'{"schema_version":1,"deny_paths":["*manifest*"]}')
        self.choose("policy", policy)
        policy.write_bytes(b"{}")
        self.assertEqual(self.choose("policy", policy)["status"], "error")
        blocked = self.app.request("audit")
        self.assertEqual(blocked["status"], "blocked")
        output = self.root / "report.json"
        self.choices.append(output)
        self.assertEqual(self.app.request("export", {"id": blocked["id"]})["status"], "saved")
        self.assertEqual(json.loads(output.read_bytes())["status"], "blocked")
        self.app.request("reset")
        for _ in range(10):
            self.assertEqual(self.app.request("audit")["status"], "pass")
        self.assertEqual(self.app.request("export", {"id": first["id"]})["status"], "error")
        self.app.request("clear")
        self.assertEqual(self.app.request("export", {"id": blocked["id"]})["status"], "error")

    def test_report_display_bounded_and_export_complete(self):
        with ZipFile(self.source, "a") as archive:
            for i in range(108):
                archive.writestr(f"assets/{i}/debug.js.map", b"data")
        self.choose("package", self.source)
        result = self.app.request("audit")
        self.assertEqual((result["count"], len(result["findings"])), (108, 100))
        destination = self.root / "findings.json"
        self.choices.append(destination)
        self.app.request("export", {"id": result["id"]})
        self.assertEqual(len(json.loads(destination.read_bytes())["findings"]), 108)

    def prepare(self):
        age = os.environ.get("VEMO_SHIELD_TEST_AGE") or shutil.which("age")
        if not age:
            self.skipTest("Requires age and age-keygen")
        env = patch.dict(os.environ, PATH=str(Path(age).resolve().parent) + os.pathsep + os.environ["PATH"])
        env.start()
        self.addCleanup(env.stop)
        self.choose("package", self.source)
        self.key = self.root / "recipient.key"
        self.choices.append(self.key)
        generated = self.app.request("generate")
        self.assertEqual(generated["status"], "generated", generated)
        self.assertNotIn("SECRET-KEY", json.dumps(generated))
        self.assertEqual(self.app.request("public")["public"], generated["public"])
        return {"recipient": generated["public"], "format": ".apk", "build": "ship-42"}

    def test_native_recovery_and_preservation(self):
        fields = self.prepare()
        envelope = self.root / "package.age"
        self.choices.append(envelope)
        self.assertEqual(self.app.request("seal", fields)["status"], "sealed")
        self.choose("encrypted", envelope)
        destination = self.root / "out.apk"
        self.choices.extend([destination] * 3)
        self.assertEqual(self.app.request("open", {**fields, "digest": "0"*64})["status"], "error")
        self.assertFalse(destination.exists())
        self.assertEqual(self.app.request("open", fields)["status"], "restored")
        self.assertEqual(self.app.request("open", fields)["status"], "error")
        self.assertEqual(destination.read_bytes(), self.source.read_bytes())

    def test_policy_blocks_seal_and_recovery(self):
        fields = self.prepare()
        envelope = self.root / "before.age"
        self.choices.append(envelope)
        self.app.request("seal", fields)
        self.choose("encrypted", envelope)
        policy = self.root / "policy.json"
        policy.write_bytes(b'{"schema_version":1,"deny_paths":["*.xml"]}')
        self.choose("policy", policy)
        for action, suffix in (("seal", ".age"), ("open", ".apk")):
            output = self.root / ("blocked" + suffix)
            self.choices.append(output)
            self.assertEqual(self.app.request(action, fields)["status"], "blocked")
            self.assertFalse(output.exists())

    @unittest.skipUnless(shutil.which("ssh-keygen"), "OpenSSH required")
    def test_signed_recovery_and_wrong_build(self):
        fields = self.prepare()
        signer = self.root / "publisher"
        subprocess.run(["ssh-keygen", "-t", "ed25519", "-q", "-N", "", "-f", signer],
                       check=True, capture_output=True)
        self.choose("signer", signer)
        envelope = self.root / "release.shield"
        self.choices.append(envelope)
        self.assertEqual(self.app.request("create", fields)["status"], "created")
        self.choose("encrypted", envelope)
        self.choose("trusted", self.root / "publisher.pub")
        self.assertEqual(self.app.request("verify", fields)["status"], "verified")
        self.assertEqual(self.app.request("open", {**fields, "build": "other"})["status"], "error")
        destination = self.root / "verified.apk"
        self.choices.append(destination)
        self.assertEqual(self.app.request("open", fields)["status"], "restored")
        self.assertEqual(destination.read_bytes(), self.source.read_bytes())

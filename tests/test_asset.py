import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from zipfile import ZipFile

from shield.asset import LIMIT, new_key, protect, read_key, unseal, verify


class NativeAssetTests(unittest.TestCase):
    def setUp(self):
        folder = TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.source = self.root / "resource.json"
        self.source.write_bytes(b'{"message":"synthetic_native_test_1234567"}')
        self.key = self.root / "access.key"
        new_key(self.key)
        self.blob = self.root / "shield.vsa"
        protect(self.source, self.key, self.blob)

    def test_fresh_nonce_and_authentication(self):
        other = self.root / "again.vsa"
        protect(self.source, self.key, other)
        data = self.blob.read_bytes()
        key = read_key(self.key)
        self.assertNotEqual(data, other.read_bytes())
        self.assertNotIn(b"synthetic_native_test_1234567", data)
        self.assertEqual(unseal(data, key), self.source.read_bytes())
        for damaged in (b"bad!" + data[4:], data[:-1], data[:-1] + bytes([data[-1] ^ 1])):
            with self.assertRaises(ValueError):
                unseal(damaged, key)
        with self.assertRaises(ValueError):
            unseal(data, bytes(32))

    def test_bad_source_and_overwrite(self):
        with self.assertRaises(FileExistsError):
            new_key(self.key)
        with self.assertRaises(FileExistsError):
            protect(self.source, self.key, self.blob)
        for raw in (b"[]", b"{}", b'{"x":NaN}', b'{"a":1,"a":2}', b" "*(LIMIT+1), b"\xff"):
            self.source.write_bytes(raw)
            out = self.root / "invalid.vsa"
            with self.assertRaises(ValueError):
                protect(self.source, self.key, out)
            self.assertFalse(out.exists())

    def test_direct_member_checks_across_three_layouts(self):
        for fmt, names, target in [
            ("apk", ["AndroidManifest.xml"], "assets/shield.vsa"),
            ("aab", ["BundleConfig.pb", "base/manifest/AndroidManifest.xml"], "base/assets/shield.vsa"),
            ("ipa", ["Payload/App.app/Info.plist"], "Payload/App.app/shield.vsa"),
        ]:
            file = self.root / ("fixture." + fmt)
            for leak in (None, self.source.read_bytes(), read_key(self.key), self.key.read_bytes()):
                with ZipFile(file, "w") as z:
                    for name in names:
                        z.writestr(name, b"demo")
                    z.write(self.blob, target)
                    if leak:
                        z.writestr("extra", b"prefix" + leak)
                if leak:
                    with self.assertRaisesRegex(ValueError, "direct package"):
                        verify(file, self.source, self.key)
                else:
                    result = verify(file, self.source, self.key)
                    self.assertEqual(result["member"], target)
                    self.assertNotIn(read_key(self.key).hex(), json.dumps(result))

    def test_mismatched_resource_or_missing_asset_fails(self):
        file = self.root / "missing.apk"
        with ZipFile(file, "w") as z:
            z.writestr("AndroidManifest.xml", b"")
        with self.assertRaises(ValueError):
            verify(file, self.source, self.key)
        with ZipFile(file, "a") as z:
            z.write(self.blob, "assets/shield.vsa")
        self.source.write_bytes(b'{"message":"changed"}')
        with self.assertRaises(ValueError):
            verify(file, self.source, self.key)

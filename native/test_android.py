"""Exercise the actual Android activity in a disposable emulator, using only demo data."""

import json
from pathlib import Path
import re
import subprocess
import time
from xml.etree import ElementTree

OUT = Path("build/native")
APP = "dev.vemodalen.shielddemo"


def adb(*args):
    result = subprocess.run(["adb", *args], capture_output=True, timeout=60)
    if result.returncode:
        raise RuntimeError("ADB operation failed: " + args[0])
    return result.stdout.decode("utf-8", errors="replace")


def wait_for(**attrs):
    for _ in range(12):
        adb("shell", "uiautomator", "dump", "/sdcard/shield-ui.xml")
        raw = adb("exec-out", "cat", "/sdcard/shield-ui.xml")
        if raw.startswith("<?xml"):
            for node in ElementTree.fromstring(raw).iter("node"):
                if all(node.get(k) == value for k, value in attrs.items()):
                    return node
        time.sleep(0.5)
    raise RuntimeError("Expected application state not reached")


def tap(node):
    left, top, right, bottom = map(int, re.findall(r"\d+", node.get("bounds")))
    adb("shell", "input", "tap", str((left + right) // 2), str((top + bottom) // 2))


def start():
    adb("shell", "am", "start", "-W", "-n", APP + "/.MainActivity")
    wait_for(text="Resource locked", package=APP)


if __name__ == "__main__":
    if adb("shell", "getprop", "ro.kernel.qemu").strip() != "1":
        raise RuntimeError("Only run this test on a disposable emulator")
    if "Success" not in adb("install", str(OUT / "ShieldDemo.apk")):
        raise RuntimeError("Android installer did not report success")
    start()
    key = (OUT / "access.key").read_text().strip()
    message = json.loads((OUT / "source.json").read_bytes())["message"]
    wrong = ("1" if key[0] == "0" else "0") + key[1:]
    for value, expected in [(wrong, "Access denied"), (key, message)]:
        tap(wait_for(**{"class": "android.widget.EditText", "package": APP}))
        adb("shell", "input", "text", value)
        tap(wait_for(text="Unlock", package=APP))
        wait_for(text=expected, package=APP)
    adb("shell", "am", "force-stop", APP)
    start()
    print("Android install, launch, rejection, resource unlock and cold restart passed.")

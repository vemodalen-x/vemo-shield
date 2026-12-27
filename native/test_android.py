"""Exercise the actual Android activity in a disposable emulator, using only demo data."""

import json
from pathlib import Path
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
    print("Installed and started the release APK in the locked state.")
    if "Success" not in adb("install", str(OUT / "ShieldTest.apk")):
        raise RuntimeError("Test APK installation failed")
    report = adb("shell", "am", "instrument", "-w", "-e", "resourceKey", key,
                 "-e", "marker", message.split()[1], "dev.vemodalen.shieldtest/.UnlockTest")
    if "INSTRUMENTATION_RESULT: check=passed" not in report:
        stage = next((s for s in ("missing_controls", "wrong_key", "correct_key", "input_not_cleared")
                      if "check=" + s in report), "instrumentation")
        raise RuntimeError(f"App UI assertion failed at {stage}")
    adb("shell", "am", "force-stop", APP)
    start()
    print("Android install, launch, rejection, resource unlock and cold restart passed.")

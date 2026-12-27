"""Build the owned sample with a fresh, out-of-package access key and resource."""

import argparse
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from shield.asset import new_key, protect, verify


def run(*args):
    subprocess.run(list(map(str, args)), check=True)


def prepare(out):
    out.mkdir(parents=True, exist_ok=False)
    message = "Unlocked " + secrets.token_hex(10)
    source, key = out / "source.json", out / "access.key"
    source.write_text(json.dumps({"message": message}), encoding="utf-8")
    new_key(key)
    assets = out / "assets"
    assets.mkdir()
    protect(source, key, assets / "shield.vsa")
    return message


def check(package, out):
    report = verify(package, out / "source.json", out / "access.key")
    marker = json.loads((out / "source.json").read_bytes())["message"]
    with ZipFile(package) as archive:
        for member in archive.infolist():
            content = archive.read(member)
            if any(marker.encode(codec) in content for codec in ("utf-8", "utf-16le", "utf-16be")):
                raise ValueError("Demo plaintext marker still visible")
    report["demo_marker_visible"] = False
    print(json.dumps(report))
    (out / f"{package.suffix[1:]}-report.json").write_text(json.dumps(report, indent=2), encoding="utf-8")


def android(out, jdk, tools, platform, instrument=False):
    code = Path("native/android")
    classes = out / "classes"
    classes.mkdir()
    java = jdk / "bin/java"
    signer = tools / "lib/apksigner.jar"
    run(jdk / "bin/javac", "--release", "8", "-classpath", platform, "-d", classes,
        code / "MainActivity.java", code / "ShieldResource.java", code / "CheckResource.java")
    run(java, "-cp", classes, "dev.vemodalen.shielddemo.CheckResource", out / "assets/shield.vsa",
        out / "access.key", out / "source.json")
    inputs = [f for f in classes.rglob("*.class") if not f.name.startswith("CheckResource")]
    run(java, "-cp", tools / "lib/d8.jar", "com.android.tools.r8.R8", "--release", "--min-api", 23,
        "--lib", platform, "--pg-conf", code / "rules.pro", "--pg-map-output", out / "mapping.txt",
        "--output", out, *inputs)
    unsigned, aligned, apk = (out / name for name in ("unsigned.apk", "aligned.apk", "ShieldDemo.apk"))
    run(tools / "aapt2", "link", "-I", platform, "--manifest", code / "AndroidManifest.xml",
        "-A", out / "assets", "-o", unsigned)
    with ZipFile(unsigned, "a", compression=ZIP_DEFLATED) as archive:
        archive.write(out / "classes.dex", "classes.dex")
    run(tools / "zipalign", "-f", "4", unsigned, aligned)
    # Disposable test certificate only. Production builds must use the app owner's signing identity.
    ks = out / "fixture.p12"
    password = "sample-signing-only"
    run(jdk / "bin/keytool", "-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", 2048,
        "-validity", 3650, "-dname", "CN=Shield Sample", "-keystore", ks,
        "-storepass", password, "-keypass", password, "-noprompt")
    run(java, "-jar", signer, "sign", "--ks", ks, "--ks-pass", "pass:" + password, "--out", apk, aligned)
    run(java, "-jar", signer, "verify", "--verbose", apk)
    check(apk, out)
    if instrument:
        test = out / "instrumentation"
        test.mkdir()
        run(jdk / "bin/javac", "--release", "8", "-classpath", platform, "-d", test,
            code / "test/UnlockTest.java")
        run(java, "-cp", tools / "lib/d8.jar", "com.android.tools.r8.D8", "--lib", platform,
            "--min-api", 23, "--output", test, *test.rglob("*.class"))
        test_apk = out / "ShieldTest.apk"
        run(tools / "aapt2", "link", "-I", platform, "--manifest", code / "test/AndroidManifest.xml",
            "-o", test_apk)
        with ZipFile(test_apk, "a", compression=ZIP_DEFLATED) as archive:
            archive.write(test / "classes.dex", "classes.dex")
        run(java, "-jar", signer, "sign", "--ks", ks, "--ks-pass", "pass:" + password, test_apk)


def ios(out, message):
    project = out / "ios"
    shutil.copytree("native/ios", project, ignore=shutil.ignore_patterns("*.xcodeproj", "*.key"))
    shutil.copyfile(out / "assets/shield.vsa", project / "App/shield.vsa")
    # These files belong to the UI test target only. The release .app is checked independently.
    shutil.copyfile(out / "access.key", project / "Tests/access.txt")
    (project / "Tests/expected.txt").write_text(message, encoding="utf-8")


if __name__ == "__main__":
    os.chdir(ROOT)
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("platform", choices=["android", "ios", "inspect-ipa"])
    parser.add_argument("--out", type=Path, default=Path("build/native"))
    parser.add_argument("--jdk", type=Path, default=os.environ.get("JAVA_HOME"))
    parser.add_argument("--tools", type=Path)
    parser.add_argument("--android-jar", type=Path)
    parser.add_argument("--instrument", action="store_true", help="Also build the separate Android UI test APK")
    args = parser.parse_args()
    if args.platform == "inspect-ipa":
        check(args.out / "unsigned.ipa", args.out)
    elif args.platform == "ios":
        ios(args.out, prepare(args.out))
    else:
        if not (args.jdk and args.tools and args.android_jar):
            parser.error("Android requires --jdk, --tools and --android-jar")
        prepare(args.out)
        android(args.out, args.jdk, args.tools, args.android_jar, args.instrument)

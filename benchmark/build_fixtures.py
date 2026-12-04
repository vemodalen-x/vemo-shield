"""Build matched synthetic fixtures for static release exposure verification."""

import argparse
import hashlib
import os
from pathlib import Path
import plistlib
import subprocess
from tempfile import TemporaryDirectory
import zipfile


BASE = Path(__file__).resolve().parent
ANDROID = BASE / "android"
PUBLIC = {"display.txt": b"Vemo Shield fixture\n"}
PRIVATE = {
    "internal/model.dat": b"GGUF\x03\x00\x00\x00" + bytes(16),
    "internal/config.dat": b'{"api_key":"synthetic_fixture_value_0123456789"}',
    "internal/rules.json": b'{"sample_scoring":{"weight":3,"offset":2}}',
}


def run(argv):
    """Use project-relative arguments for native Android tools on Windows."""
    project = BASE.parent
    args = [str(argv[0])]
    for arg in argv[1:]:
        if isinstance(arg, Path) and arg.is_relative_to(project):
            arg = arg.relative_to(project)
        args.append(str(arg))
    subprocess.run(args, cwd=project, check=True)


def build_aab(artifact, assets_path, dex, java, aapt2, platform_jar, bundletool, staging):
    """Build a base module from AAPT2 protobuf output and validate the resulting bundle."""
    proto = staging / "proto.zip"
    module = staging / "base.zip"
    bundle = staging / "fixture.aab"
    run([aapt2, "link", "--proto-format", "-I", platform_jar, "--manifest", ANDROID / "AndroidManifest.xml",
         "-A", assets_path, "-o", proto])
    with zipfile.ZipFile(proto) as compiled, zipfile.ZipFile(module, "w", compression=zipfile.ZIP_DEFLATED) as base:
        base.writestr("manifest/AndroidManifest.xml", compiled.read("AndroidManifest.xml"))
        for member in compiled.namelist():
            if member == "resources.pb" or (member.startswith(("res/", "assets/")) and not member.endswith("/")):
                base.writestr(member, compiled.read(member))
        base.write(dex, "dex/classes.dex")
    tool = [java, "-jar", bundletool]
    run([*tool, "build-bundle", f"--modules={module}", f"--output={bundle}"])
    run([*tool, "validate", f"--bundle={bundle}"])
    bundle.replace(artifact)


def build_android(out, java_home, build_tools, platform_jar, *, bundletool=None, bundle_aapt2=None):
    """Build two signed reference APKs with one shared Activity and a synthetic asset delta."""
    extension = ".exe" if os.name == "nt" else ""
    java = java_home / "bin" / f"java{extension}"
    javac = java_home / "bin" / f"javac{extension}"
    keytool = java_home / "bin" / f"keytool{extension}"
    aapt2 = build_tools / f"aapt2{extension}"
    zipalign = build_tools / f"zipalign{extension}"
    apksigner = [java, "-jar", build_tools / "lib/apksigner.jar"]
    staging = out / "android-build"
    classes = staging / "classes"
    classes.mkdir(parents=True, exist_ok=True)
    run([javac, "--release", "8", "-classpath", platform_jar, "-d", classes, ANDROID / "MainActivity.java"])
    run([java, "-cp", build_tools / "lib/d8.jar", "com.android.tools.r8.D8", "--lib", platform_jar,
         "--min-api", "23", "--output", staging, *sorted(classes.rglob("*.class"))])
    key = staging / "fixture.p12"
    password = "public-fixture-only"
    if not key.exists():
        run([keytool, "-genkeypair", "-alias", "fixture", "-keyalg", "RSA", "-keysize", "2048",
             "-validity", "3650", "-dname", "CN=Vemo Shield Synthetic Fixture", "-keystore", key,
             "-storepass", password, "-keypass", password, "-noprompt"])
    for variant, assets in variants():
        with TemporaryDirectory(prefix=f"{variant}-", dir=staging) as temporary:
            variant_dir = Path(temporary)
            assets_path = variant_dir / "assets"
            for relative, data in assets.items():
                target = assets_path / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
            unsigned = variant_dir / "unsigned.apk"
            aligned = variant_dir / "aligned.apk"
            artifact = out / f"{variant}.apk"
            dex = staging / "classes.dex"
            run([aapt2, "link", "-I", platform_jar, "--manifest", ANDROID / "AndroidManifest.xml",
                 "-A", assets_path, "-o", unsigned])
            with zipfile.ZipFile(unsigned, "a", compression=zipfile.ZIP_DEFLATED) as archive:
                archive.write(dex, "classes.dex")
            run([zipalign, "-f", "4", unsigned, aligned])
            run([*apksigner, "sign", "--ks", key, "--ks-pass", f"pass:{password}", "--out", artifact, aligned])
            run([*apksigner, "verify", "--verbose", artifact])
            if bundletool is not None:
                build_aab(out / f"{variant}.aab", assets_path, dex, java, bundle_aapt2, platform_jar,
                          bundletool, variant_dir)


def variants():
    """Return a baseline and a build with only the public asset."""
    return (("baseline", PUBLIC | PRIVATE), ("protected", PUBLIC))


def build_ipa(out):
    """Make IPA-shaped resource archives for a static inventory comparison."""
    root = "Payload/ShieldFixture.app/"
    info = plistlib.dumps({"CFBundleIdentifier": "dev.vemodalen.shieldfixture", "CFBundlePackageType": "APPL"})
    for variant, assets in variants():
        with zipfile.ZipFile(out / f"{variant}.ipa", "w", compression=zipfile.ZIP_DEFLATED) as archive:
            archive.writestr(zipfile.ZipInfo(root + "Info.plist"), info)
            for relative, data in assets.items():
                archive.writestr(zipfile.ZipInfo(root + "assets/" + relative), data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=BASE / "out")
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--build-tools", type=Path)
    parser.add_argument("--platform-jar", type=Path)
    parser.add_argument("--bundletool-jar", type=Path, help="Build and validate AAB fixtures with this bundletool JAR")
    parser.add_argument("--bundle-aapt2", type=Path, help="AAPT2 executable from Google Maven for AAB fixtures")
    args = parser.parse_args()
    android = (args.java_home, args.build_tools, args.platform_jar)
    if any(android) and not all(android):
        parser.error("Android builds require --java-home, --build-tools and --platform-jar together")
    bundle = (args.bundletool_jar, args.bundle_aapt2)
    if any(bundle) and not (all(bundle) and all(android)):
        parser.error("AAB builds require the APK build tools, --bundletool-jar and --bundle-aapt2")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    extensions = ["ipa"]
    if all(android):
        build_android(out, *(arg.resolve() for arg in android),
                      bundletool=args.bundletool_jar.resolve() if args.bundletool_jar else None,
                      bundle_aapt2=args.bundle_aapt2.resolve() if args.bundle_aapt2 else None)
        extensions.append("apk")
        if all(bundle):
            extensions.append("aab")
    build_ipa(out)
    for extension in extensions:
        for variant, _ in variants():
            artifact = out / f"{variant}.{extension}"
            print(f"{hashlib.sha256(artifact.read_bytes()).hexdigest()}  {artifact.name}")


if __name__ == "__main__":
    main()

"""Build a Windows x64 portable desktop ZIP from this checkout and a verified age archive."""

import argparse
from hashlib import sha256
from importlib.metadata import distribution
import os
from pathlib import Path
import platform
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile, ZIP_DEFLATED

from setup_age_ci import ASSETS

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from shield import __version__


def icon(target):
    from resvg_py import svg_to_bytes

    html = (ROOT / "shield/ui/index.html").read_text(encoding="utf-8")
    shape = html.split('<div class="brand"><svg', 1)[1].split('>', 1)[1].split('</svg>', 1)[0]
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="-2 0 44 44">' + shape + '</svg>'
    sizes = [16, 32, 48, 64, 128, 256]
    header = struct.pack("<HHH", 0, 1, len(sizes))
    images = b""
    for size in sizes:
        data = svg_to_bytes(svg_string=svg, width=size, height=size)
        header += struct.pack("<4BHHII", size % 256, size % 256, 0, 0, 1, 32, len(data),
                              6 + 16 * len(sizes) + len(images))
        images += data
    target.write_bytes(header + images)


def notices(directory):
    directory.mkdir()
    (directory / "Python.txt").write_bytes(Path(sys.base_prefix, "LICENSE_PYTHON.txt").read_bytes()
                                          if Path(sys.base_prefix, "LICENSE_PYTHON.txt").exists()
                                          else Path(sys.base_prefix, "LICENSE.txt").read_bytes())
    for name in ("pywebview", "pythonnet", "clr_loader", "cffi", "pycparser", "bottle",
                 "typing_extensions", "pyinstaller", "packaging", "setuptools", "cryptography"):
        dist = distribution(name)
        for file in dist.files or ():
            if ".dist-info/" in str(file) and file.name.startswith(("LICENSE", "COPYING")):
                (directory / f"{name}-{file.name}.txt").write_bytes(file.locate().read_bytes())
    for name in ("proxy_tools.txt", "WebView2-LICENSE.txt", "WebView2-NOTICE.txt"):
        (directory / name).write_bytes((ROOT / "benchmark/notices" / name).read_bytes())


def build(age_zip, output):
    if os.name != "nt" or platform.machine().lower() != "amd64":
        raise RuntimeError("Build on Windows x64")
    if sha256(age_zip.read_bytes()).hexdigest() != ASSETS["Windows", "amd64"][1]:
        raise ValueError("The age ZIP does not match the pinned release")
    output.mkdir(parents=True, exist_ok=True)
    archive = output / f"Vemo-Shield-{__version__}-Desktop-Windows-x64.zip"
    with TemporaryDirectory(dir=ROOT / "build") as temp:
        scratch = Path(temp)
        icon(scratch / "shield.ico")
        subprocess.run([
            sys.executable, "-m", "PyInstaller", "--windowed", "--onedir", "--noupx",
            "--log-level", "WARN", "--name", "VemoShield", "--icon", str(scratch / "shield.ico"),
            "--specpath", temp, "--workpath", str(scratch / "work"), "--distpath", str(scratch / "dist"),
            "--paths", str(ROOT), "--add-data", f"{ROOT / 'shield/ui'};shield/ui",
            str(ROOT / "benchmark/desktop_entry.py"),
        ], cwd=ROOT, check=True)
        app = scratch / "dist/VemoShield"
        (app / "age").mkdir()
        with ZipFile(age_zip) as backend:
            for name in ("age/age.exe", "age/age-keygen.exe", "age/LICENSE"):
                (app / name).write_bytes(backend.read(name))
        notices(app / "licenses")
        (app / "README.txt").write_bytes(b"\xef\xbb\xbf" + (ROOT / "docs/desktop.md").read_bytes())
        (app / "release-policy.json").write_bytes(b'{"schema_version":1}\n')
        with ZipFile(archive, "w", compression=ZIP_DEFLATED) as out:
            for path in sorted(app.rglob("*")):
                if path.is_file():
                    out.write(path, path.relative_to(app.parent).as_posix())
    print(sha256(archive.read_bytes()).hexdigest(), archive)


if __name__ == "__main__":
    args = argparse.ArgumentParser(description=__doc__)
    args.add_argument("--age-zip", type=Path, required=True)
    args.add_argument("--output", type=Path, required=True)
    options = args.parse_args()
    (ROOT / "build").mkdir(exist_ok=True)
    build(options.age_zip.resolve(), options.output.resolve())

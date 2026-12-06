"""Install the pinned age binaries used in the integration test matrix."""

from hashlib import sha256
from io import BytesIO
import os
from pathlib import Path
import platform
import sys
import tarfile
from urllib.request import urlopen
import zipfile


VERSION = "v1.4.0"
ASSETS = {
    ("Windows", "amd64"): ("windows-amd64.zip", "127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f"),
    ("Linux", "amd64"): ("linux-amd64.tar.gz", "63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd"),
    ("Darwin", "amd64"): ("darwin-amd64.tar.gz", "1e85787809b37cd1917f67029f47f47ee9c9940545beb1f60e08ee5feac3fade"),
    ("Darwin", "arm64"): ("darwin-arm64.tar.gz", "4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876"),
}


def install(directory):
    """Verify the upstream digest and copy only the two expected binary members."""
    machine = platform.machine().lower()
    machine = "amd64" if machine == "x86_64" else machine
    suffix, expected = ASSETS[platform.system(), machine]
    url = f"https://github.com/FiloSottile/age/releases/download/{VERSION}/age-{VERSION}-{suffix}"
    with urlopen(url, timeout=60) as response:
        data = response.read()
    if sha256(data).hexdigest() != expected:
        raise ValueError("Pinned age release asset checksum differs")
    directory.mkdir(parents=True, exist_ok=True)
    if suffix.endswith(".zip"):
        with zipfile.ZipFile(BytesIO(data)) as archive:
            for name in ("age.exe", "age-keygen.exe"):
                (directory / name).write_bytes(archive.read(f"age/{name}"))
    else:
        with tarfile.open(fileobj=BytesIO(data), mode="r:gz") as archive:
            for name in ("age", "age-keygen"):
                target = directory / name
                with archive.extractfile(f"age/{name}") as binary:
                    target.write_bytes(binary.read())
                target.chmod(0o755)


if __name__ == "__main__":
    out = Path(sys.argv[1]).resolve()
    install(out)
    if github_path := os.environ.get("GITHUB_PATH"):
        with Path(github_path).open("a", encoding="utf-8") as stream:
            print(out, file=stream)

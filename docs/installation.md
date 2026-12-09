# Installation

[中文](#中文)

These commands target 1.0.0. Check the exact version on the release page or build from this checkout with `python -m pip wheel --no-deps -w dist .`. For [signed delivery](delivery.md) install OpenSSH with file-signing support separately. The base audit needs only Python.

Use Python 3.10 or later. Save `SHA256SUMS.txt` next to the downloaded ZIP or wheel and compare the corresponding SHA-256 before installing. [Vemo Shield GitHub Releases](https://github.com/vemodalen-x/vemo-shield/releases/latest)

| Platform | Release asset | Runtime |
| --- | --- | --- |
| Windows x64 | `Vemo-Shield-1.0.0-Windows-x64.zip` | Python 3.10+. The ZIP includes checked age binaries and their license. |
| macOS and Linux | `vemo_shield-1.0.0-py3-none-any.whl` | Python 3.10+. Install age 1.4+ to use encrypted transfer. |

### Windows PowerShell

Verify the ZIP with `Get-FileHash -Algorithm SHA256 .\Vemo-Shield-1.0.0-Windows-x64.zip`. Extract it and run these commands in the extracted directory.

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install --no-deps .\vemo_shield-1.0.0-py3-none-any.whl
.\.venv\Scripts\python.exe -m shield.mobile --help
.\.venv\Scripts\python.exe -m shield.release --help
.\.venv\Scripts\python.exe -m shield.transfer --help
.\.venv\Scripts\python.exe -m shield.delivery --version
& .\age\age.exe --version
```

Pass `--age .\age\age.exe` before `seal` or `open` when using the bundled executable. The Windows kit includes a starter `release-policy.json`.

### macOS and Linux

Use `shasum -a 256 vemo_shield-1.0.0-py3-none-any.whl` on macOS or `sha256sum vemo_shield-1.0.0-py3-none-any.whl` on Linux. Install age from the upstream release for your platform, and use an absolute executable path or an absolute directory on `PATH`. [Official age downloads](https://github.com/FiloSottile/age/releases/tag/v1.4.0)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install --no-deps ./vemo_shield-1.0.0-py3-none-any.whl
.venv/bin/python -m shield.transfer --help
.venv/bin/python -m shield.delivery --version
age --version
```

After activating either virtual environment, the installed aliases are `vemo-shield`, `vemo-shield-release`, `vemo-shield-transfer` and `vemo-shield-delivery`. [Release policy and CI](release-gate.md) · [Windows and Unix transfer walkthroughs](transfer.md)

### Troubleshooting

- `age was not found` means the transfer command needs the executable location. Supply `--age /absolute/path/to/age` before the operation. A native identity from `age-keygen` 1.4+ uses an `age1pq1…` public key.
- Exit `1` from a policy-controlled seal means the package was blocked. Check the JSON for a denied path, a finding or incomplete coverage. Increase the explicitly reviewed byte limit if a legitimate large member was only partly read. Shield 1.0 can inspect ZIP-based archives within its nested limits. [Coverage settings](release-gate.md)
- Exit `2` indicates an input, authentication, digest or output error. Keep the existing file or pick a fresh output path. On macOS and Linux, the output filesystem needs hard-link support for atomic no-overwrite publication. Restoration uses temporary space for the authenticated package before it is copied to the output directory.

## 中文

以下说明对应 1.0.0，请核对下载页面的版本号。若使用本地源码，在仓库根目录运行 `python -m pip install .` 即可安装。签名交付另需支持 `ssh-keygen -Y sign` 和 `-Y verify` 的 OpenSSH。 [签名交付与密钥准备](delivery.md)

从 GitHub Releases 下载 Windows x64 ZIP 或 Python wheel，安装前用 `SHA256SUMS.txt` 核对 SHA-256。Windows ZIP 含加密所需的 age。macOS 和 Linux 需另装官方 age 1.4+。三种平台均需 Python 3.10+。 [下载](https://github.com/vemodalen-x/vemo-shield/releases/latest)

Windows 用户解压后运行上方 PowerShell 命令。macOS 和 Linux 用户按上方命令创建虚拟环境并安装 wheel。发送方接收收件人公钥，审计后封存安装包。收件人保管私钥，并可按可信渠道提供的 SHA-256 验证恢复件。命令的 `0` 表示成功，门禁的 `1` 表示拦截，`2` 表示执行或输入错误。 [Android 和 iOS 操作示例](transfer.md) · [发布策略与 CI](release-gate.md)

# Vemo Shield 1.2 preview

[Protect an app resource at build time](docs/native.md) · [Android and iOS installation checks](https://github.com/vemodalen-x/vemo-shield/actions/workflows/native.yml)

The preview includes two source-based native samples. Encrypt a JSON resource before packaging, install the app normally and unlock the data with a separate key. Compiled code remains inspectable. Physical iPhone installation requires an owner-signed build and separate device verification.

## Stable 1.1 release

**Inspect Android and iOS packages, encrypt them for recipients and verify signed deliveries locally.**

[Download Windows Desktop](https://github.com/vemodalen-x/vemo-shield/releases/download/v1.1.0/Vemo-Shield-1.1.0-Desktop-Windows-x64.zip) · [中文快速上手](docs/desktop.md) · [CLI setup](docs/installation.md) · [Signed delivery](docs/delivery.md) · [Upgrade notes](CHANGELOG.md)

Extract the entire Desktop ZIP and double-click `VemoShield.exe`. No Python installation is needed. The Chinese interface includes an audit report, encryption, recovery and recipient key management. The Windows app uses WebView2. It processes the selected files locally.

![Vemo Shield Windows desktop](docs/desktop.png)

Pin a publisher's Ed25519 public key, the expected build ID and a local policy. Verify an encrypted delivery offline before accepting it. The recipient repeats the audit before the restored package is written. Signed delivery requires OpenSSH with file-signing support.

## What it checks

Vemo Shield audits Android APK/AAB and iOS IPA files locally. It checks model paths and file signatures, inline credential patterns, signing material, debug artifacts and project-specific paths. A JSON report ties each finding to the package SHA-256 and records scan coverage. The audit commands run on Python 3.10+ with the standard library.

The transfer command uses age 1.4+ to seal a package for recipients' public keys and restore its original bytes. A JSON release policy can block sealing when an audit fails. [Encrypted delivery guide](docs/transfer.md)

[Download the release](https://github.com/vemodalen-x/vemo-shield/releases/latest) · [Installation](docs/installation.md) · [简体中文](README.zh-CN.md) · [Benchmark and evidence](benchmark/README.md)

## Install and check

The separate Windows CLI kit includes age and the Python wheel. On macOS and Linux, install the wheel and age 1.4+ for encrypted delivery. Run the commands below after installing the wheel. [Download and setup instructions](docs/installation.md)

```text
python -m shield.mobile --help
python -m shield.release --help
python -m shield.transfer --help
python -m shield.delivery --version
```

## Run an audit

From the repository root, point the CLI at a release artifact you own.

```bash
python -m shield.mobile app-release.apk --fail-on-warning --deny-path '*/internal/*'
```

Use `python -m pip install .` to install the `vemo-shield` command. Shield 1.0 streams up to 32 MiB per member and 128 MiB per package by default. It also audits one level of nested ZIP-based archives up to 8 MiB each. Use `--max-member-bytes`, `--max-total-bytes`, `--max-nested-depth` and `--max-nested-bytes` to tune those limits. Path globs match the full member name case-insensitively. Without `--fail-on-warning` the CLI runs in report-only mode. [Coverage and policy settings](docs/release-gate.md)

| Status | Meaning |
| --- | --- |
| `0` | Audit completed. In strict mode, there were no findings. |
| `1` | Strict mode found an asset, ambiguity or coverage gap. |
| `2` | The input file or audit arguments were invalid. |

## What the benchmark measured

REA 7.0.0 inventoried six fixtures spanning signed Android APKs, Android App Bundles validated with `bundletool`, and unsigned IPA-shaped resource archives. Its inventory listed all three control assets in each baseline and zero in each asset-minimized variant. The release gate blocked all baselines and passed all minimized variants. REA/JADX found `MainActivity` in both APKs.

The authenticated delivery benchmark restored the original bytes of a public Android APK and a public iPhoneOS IPA. Android SDK `apksigner` verified the recovered APK. The negative cases cover a wrong key, altered or truncated ciphertext and a mismatched expected hash. Encryption protects packages in storage and transit. After decryption, the original app and its contents are available to the recipient. [Transfer test results](benchmark/transfer-results.json)

## Gate a release in CI

Commit a JSON policy and run the gate on the exact files your pipeline will upload. You can scan multiple platforms in one invocation. [Policy reference and Gradle/Xcode examples](docs/release-gate.md)

```bash
vemo-shield-release --policy release-policy.json app-release.aab App.ipa --report exposure-report.json
```

## Tests

```bash
python -m unittest discover -s tests -v
```

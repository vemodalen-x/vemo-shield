# Signed mobile delivery · 签名交付

Use `vemo-shield-delivery` for publisher verification and encrypted recovery. Use [transfer](transfer.md) for plain age interoperability. Install Python 3.10+, age 1.4+ and OpenSSH with `ssh-keygen -Y sign` and `-Y verify`. The signed workflow runs offline. [OpenSSH manual](https://man.openbsd.org/ssh-keygen.1)

## 准备与信任

1. 收件人在自己的机器上运行 `age-keygen -o recipient.key`，再用 `age-keygen -y recipient.key` 取得公钥。只把公钥交给发送方，双方通过可信渠道核对。
2. 发送方准备独立的 Ed25519 签名密钥和同名的 `.pub` 公钥。可运行 `ssh-keygen -t ed25519 -f publisher.key`。生产使用受保护的密钥，预先在可信的 SSH agent 中解锁。签名命令不会收集密码。收件人从独立可信渠道获取并固定 `publisher.key.pub`。
3. 双方核对构建编号和版本库中的策略。策略按原始字节计算摘要，换行差异也会导致失败。每次构建用唯一编号，推荐包含提交摘要。不要直接采信包内的编号、公钥或策略。重复使用同一编号无法识别同编号旧包。
4. Windows 解压安装后，先激活虚拟环境并运行 `$env:Path = "$(Resolve-Path .\age);$env:Path"`。OpenSSH 需单独可用。以下命令均在激活后的环境执行，按实际文件替换路径和公钥。默认策略文件内容为 `{"schema_version":1}`。示例目录应可写，私钥放在受保护的位置。

## Create, verify and open

On the recipient machine generate the age identity and send only its public key to the publisher. On the publisher machine prepare a dedicated Ed25519 signing key and its adjacent `.pub` file. Use a preloaded SSH agent for protected keys. Authenticate both public keys independently. Pin the exact policy bytes and a unique build identifier from a trusted build record.

```text
vemo-shield-delivery create App.ipa App.shield --recipient YOUR_AGE_PUBLIC_KEY --sign-key publisher.key --policy release-policy.json --build-id ios-42
vemo-shield-delivery verify App.shield --trusted-key publisher.key.pub --policy release-policy.json --build-id ios-42
vemo-shield-delivery open App.shield Restored.ipa --identity recipient.key --trusted-key publisher.key.pub --policy release-policy.json --build-id ios-42
```

The publisher runs the first command. The receiver runs the last two. Use the corresponding `.apk` or `.aab` input and output extensions for Android. Repeat `--recipient` for multiple recipients. Tool locations can be set before the subcommand with `--age PATH` and `--ssh-keygen PATH`.

- `create` audits the source, checks the bytes sent to age against the audit, signs the manifest, verifies the signature against the adjacent public key and publishes a new file.
- `verify` checks the signed manifest, expected build, policy digest and encrypted bytes without an age identity. It cannot evaluate plaintext.
- `open` repeats verification, authenticates decryption, matches the package digest and format, and re-runs the policy in private temporary storage before creating the requested output. Keep temporary storage and the destination private. Allow space for ciphertext, temporary plaintext and the final package.
- Exit 0 indicates success, 1 a policy block and 2 an error. Existing outputs are preserved. The recipient still needs normal platform signature and installation checks.

## Format and limits

The `.shield` file is a three-entry stored ZIP with no ZIP64 or archive comment. The public `manifest.json` is sorted compact ASCII JSON with one LF. Schema 1 signs the build ID, format, schema version and SHA-256 of the exact policy, original package and `package.age`. `manifest.sig` is an OpenSSH signature in namespace `vemo-shield-delivery-v1`. ZIP timestamps and other wrapper metadata are outside the signature. The envelope limit is 2000 MiB. Each metadata file is limited to 16 KiB. Build IDs are 1–128 ASCII characters, start with a letter or digit and permit letters, digits and `._+@/-`.

交付清单中的构建编号、文件格式和摘要可见。签名确认发送方和对应内容，无法单独证明构建系统可信或应用安全。解密恢复原包后，可按原方式分析。签名密钥与收件人私钥各自保管，均不应放入交付包。签名密钥轮换时先通过可信渠道更新固定公钥。

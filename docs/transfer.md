# Vemo Shield 加密交付

Vemo Shield 面向开发团队的安装包交付流程。它可在 APK、AAB 或 IPA 离开构建环境前执行发布审计，再把安装包加密成标准 `.age` 文件。授权收件人恢复原始字节后，按正常的平台流程验签和安装。加密覆盖交付和存储阶段，解密后恢复原包及其可分析内容。 [age v1.4.0](https://github.com/FiloSottile/age/releases/tag/v1.4.0)

## Windows x64 分发包

解压后按安装说明建立 `.venv`。分发包含 Python wheel、官方 `age.exe` 和 `age-keygen.exe`、实测摘要及第三方许可证。以下 PowerShell 命令在解压目录运行。 [安装说明](installation.md)

```powershell
$age = (Resolve-Path .\age\age.exe).Path
& .\age\age-keygen.exe -o recipient.key
$recipient = & .\age\age-keygen.exe -y recipient.key
```

实际交付时由收件人在自己的设备生成密钥，只把 `$recipient` 公钥交给发送方。将 `recipient.key` 留在收件人控制的私有目录中。使用 wheel 的其他平台从官方源安装 age 1.4+，把 `--age` 指向该程序，或将它加入 `PATH`。

## 发送方加密

`--policy` 可选。非零退出代表交付失败，审核通过时报告会记录策略、明文和密文的 SHA-256。输出路径需是新文件。

```powershell
.\.venv\Scripts\python.exe -m shield.transfer --age $age seal .\app-release.apk .\app-release.apk.age --recipient $recipient --policy .\release-policy.json
```

将 `.age` 发送给收件人。若需验证交付件与某次构建一致，另通过可信渠道传递报告中的 `package_sha256`。 `.age` 也能由兼容的 age CLI 解密。 [发布策略说明](release-gate.md)

## 收件人恢复

把 `EXPECTED_SHA256` 替换为发送方通过可信渠道提供的包哈希。APK、AAB 和 IPA 的恢复流程相同，输出扩展名与原格式一致。解密在收件人控制的目录中运行。密钥错误、密文损坏或哈希不符会返回非零退出码，并保留已有文件。

```powershell
.\.venv\Scripts\python.exe -m shield.transfer --age $age open .\app-release.apk.age .\restored.apk --identity .\recipient.key --expect-sha256 EXPECTED_SHA256
```

### macOS 与 Linux 的 iOS 示例

以下示例假定已安装 wheel、age 和 age-keygen。收件人生成 `recipient.key`，将公钥通过可信渠道交给发送方。发送方命令中的 `RECIPIENT_PUBLIC_KEY` 需要替换为收到的公钥。

```sh
age-keygen -o recipient.key
age-keygen -y recipient.key
.venv/bin/python -m shield.transfer seal App.ipa App.ipa.age --recipient RECIPIENT_PUBLIC_KEY --policy release-policy.json
.venv/bin/python -m shield.transfer open App.ipa.age restored.ipa --identity recipient.key --expect-sha256 EXPECTED_SHA256
```

发送方用 `package_sha256` 告知收件人应恢复的包。加密验证确保密文完整性，可信渠道传递的 SHA-256 用于确认发送方指定的原包。恢复过程验证完成后才向目标目录发布文件。

## 实测范围

复测使用公开发布的 Appium ApiDemos APK 与 Termoso iPhoneOS IPA，下载件均通过上游 SHA-256 校验。两份 `.age` 经 Shield 和原生 age 解密均恢复相同字节。APK 恢复后用 Android SDK 的 `apksigner` 验签。IPA 含 iPhoneOS Mach-O 可执行文件，本次验证覆盖其文件完整性，真机签名、安装及运行尚待验证。 [Android 样本](https://github.com/appium/android-apidemos/releases/tag/v6.0.18) · [iOS 样本](https://github.com/termoso/termoso/releases/tag/v0.12.1)

Shield 1.0的默认发布策略可完整扫描 Appium APK 的嵌套 APK，以及 Termoso IPA 的约 19 MB 可执行文件。关闭嵌套扫描或将单文件上限降至 8 MiB 时，相应样本仍会被拦截。 [证据 JSON](../benchmark/transfer-results.json) · [v0.5.1 对照](https://github.com/vemodalen-x/vemo-shield/blob/v0.5.1/benchmark/transfer-results.json)

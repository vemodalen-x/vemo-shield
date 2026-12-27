# Vemo Shield 1.2 预览

[应用内资源保护与原生示例](docs/native.md) · [Android 与 iOS 安装测试](https://github.com/vemodalen-x/vemo-shield/actions/workflows/native.yml)

在自有工程构建前加密 JSON 资源，使用 Android 和 iOS 原生读取代码。应用按平台原有流程签名安装，打开后用包外密钥解锁数据。已有的 .age 和 .shield 交付文件仍需先解密。iPhone 真机分发需要开发团队签名与设备验证。

## 1.1 稳定版

**[下载 Windows x64 桌面版](https://github.com/vemodalen-x/vemo-shield/releases/download/v1.1.0/Vemo-Shield-1.1.0-Desktop-Windows-x64.zip)** · [桌面操作指南](docs/desktop.md) · [版本记录](CHANGELOG.md)

完整解压 ZIP 后双击 `VemoShield.exe`，无需安装 Python。点击「选择安装包」即可自动审计。点击「密钥管理」生成收件人密钥，然后用「加密交付」和「解密恢复」完成本机试用。界面使用 WebView2，文件在本机处理。

![桌面版主界面](docs/desktop.png)

[签名交付](docs/delivery.md)让收件人在解密前核对发送方、构建编号、策略和密文。解密后会再次审计，全部通过才写入目标文件。签名交付需要支持文件签名的 OpenSSH。

**在移动应用发布前审计资产，并为指定收件人加密安装包。**

Vemo Shield 在本地审计 Android APK/AAB 和 iOS IPA。它检测模型路径及文件头、内嵌凭证特征、签名材料和调试产物，也支持按项目配置禁止打包的路径。报告记录安装包 SHA-256、告警和扫描覆盖情况，供 CI 判断是否放行。运行只需 Python 3.10+。

加密交付使用 `age` 1.4+。收件人用自己的私钥解密，恢复原安装包和原有签名数据。可把发布策略接入加密步骤，审计不通过就停止交付。 [加密交付指南](docs/transfer.md)

[GitHub Releases 下载](https://github.com/vemodalen-x/vemo-shield/releases/latest) · [完整安装说明](docs/installation.md) · [加密交付操作](docs/transfer.md) · [实测报告](benchmark/README.md) · [English](README.md)

## 命令行安装

Windows x64 命令行工具包包含 `age` 和 Python wheel。macOS 与 Linux 可安装同一个 wheel，加密交付另需安装 age 1.4+。从源码安装可在仓库根目录执行 `python -m pip install .`。以下命令用于确认安装和版本。 [安装、校验与故障排查](docs/installation.md#中文)

```text
python -m shield.mobile --help
python -m shield.release --help
python -m shield.transfer --help
python -m shield.delivery --version
```

## 快速开始

在仓库根目录运行，替换为你自己的应用安装包。

```bash
python -m shield.mobile app-release.apk --fail-on-warning --deny-path '*/internal/*'
```

严格模式中，`0` 表示通过，`1` 表示发现敏感资产或扫描缺口，`2` 表示输入或参数错误。Shield 1.0采用按块扫描，默认每个成员最多读取 32 MiB，每个包累计最多 128 MiB。默认也会扫描一层、不超过 8 MiB 的嵌套 ZIP 类归档。可用 `python -m pip install .` 安装 `vemo-shield` 命令。 [预算与选项](docs/release-gate.md)

## REA 实测

下图为示例包中的模拟凭证与模型触发拦截时的实际界面。

![示例审计报告](docs/audit-example.png)

REA 7.0.0 检查了 APK、AAB 和 IPA 三组共 6 个样本，每个基线包检出 3 项测试资产，每个精简包检出 0 项。发布门禁拦截全部基线包，放行全部精简包。REA/JADX 在前后两个 Android APK 中均识别到了 `MainActivity`。

APK 样本经 `apksigner` 验签，AAB 样本经 `bundletool validate` 校验。iOS 样本是用于静态资源检查的未签名 IPA 结构归档。结果覆盖这组样本的打包资产可见性，真机安装、iOS 签名和运行时行为待验证。

加密交付另用从上游下载的真实 APK 与 iPhoneOS IPA 完成复测。授权解密能恢复原始字节，Android 恢复件通过验签。加密覆盖存储与传输，收件人解密后可读取原包内容。 [真实安装包加密报告](benchmark/transfer-results.json)

## 接入发布流水线

把 JSON 策略提交到应用仓库，在 Gradle 打包或 Xcode 导出后、上传前执行。确需随包分发的离线模型，可按包内路径和 SHA-256 审批。凭证、禁止路径和扫描缺口仍会拦截发布。 [策略字段与接入示例](docs/release-gate.md)

```bash
vemo-shield-release --policy release-policy.json app-release.aab App.ipa --report exposure-report.json
```

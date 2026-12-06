# Vemo Shield 0.5.1

**移动应用发布审计与加密交付。** Vemo Shield 可在 APK、AAB 和 IPA 上传或分享前检查误打包的模型、凭证和内部文件。通过发布门禁的安装包可使用指定收件人的公钥封存成 `.age` 文件。收件人解密后恢复原始安装包。

- **发布门禁**支持版本化策略、批量扫描、包 SHA-256 和覆盖记录。
- **加密交付**使用标准 age 格式。解密可验证指定的原包 SHA-256，输出不会覆盖已有文件。
- **代码审查修复**限定加密程序的查找范围，恢复文件通过认证及校验后才进入交付目录。
- **真实样本验证**使用 Appium ApiDemos APK 和 Termoso iPhoneOS IPA。恢复件逐字节一致，Android 恢复件通过 `apksigner` 验签。错误密钥、密文篡改和截断都触发失败。

REA 7.0.0 能盘点原包和恢复包的成员，两份密文均未被识别为可盘点的安装包。加密的保护范围为存储和传输阶段。iOS 真机安装及运行兼容性待验证。

Windows x64 分发包含 Python wheel、age 1.4.0、使用说明、校验清单和实测数据。macOS 和 Linux 可使用通用 wheel 与官方 age。需要 Python 3.10+。 [完整安装说明](installation.md) · [实测样本](../benchmark/transfer-results.json)

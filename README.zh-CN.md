# Vemo Shield

**在移动应用发布前审计资产，并为指定收件人加密安装包。**

Vemo Shield 在本地审计 Android APK/AAB 和 iOS IPA。它检测模型路径及文件头、内嵌凭证特征、签名材料和调试产物，也支持按项目配置禁止打包的路径。报告记录安装包 SHA-256、告警和扫描覆盖情况，供 CI 判断是否放行。运行只需 Python 3.10+。

加密交付使用 `age` 1.4+。收件人用自己的私钥解密，恢复原安装包和原有签名数据。可把发布策略接入加密步骤，审计不通过就停止交付。 [加密交付指南](docs/transfer.md)

[English](README.md) · [REA 验证方法](benchmark/README.md) · [实测结果 JSON](benchmark/results.json)

## 快速开始

在仓库根目录运行，替换为你自己的应用安装包。

```bash
python -m shield.mobile app-release.apk --fail-on-warning --deny-path '*/internal/*'
```

严格模式中，`0` 表示通过，`1` 表示发现敏感资产或扫描缺口，`2` 表示输入或参数错误。默认每个成员读取最多 8 MiB，累计最多 128 MiB，可通过 `--max-member-bytes` 和 `--max-total-bytes` 调整。可用 `python -m pip install .` 安装 `vemo-shield` 命令。

## REA 实测

REA 7.0.0 检查了 APK、AAB 和 IPA 三组共 6 个样本，每个基线包检出 3 项测试资产，每个精简包检出 0 项。发布门禁拦截全部基线包，放行全部精简包。REA/JADX 在前后两个 Android APK 中均识别到了 `MainActivity`。

APK 样本经 `apksigner` 验签，AAB 样本经 `bundletool validate` 校验。iOS 样本是用于静态资源检查的未签名 IPA 结构归档。结果覆盖这组样本的打包资产可见性，真机安装、iOS 签名和运行时行为待验证。

## 接入发布流水线

把 JSON 策略提交到应用仓库，在 Gradle 打包或 Xcode 导出后、上传前执行。确需随包分发的离线模型，可按包内路径和 SHA-256 审批。凭证、禁止路径和扫描缺口仍会拦截发布。 [策略字段与接入示例](docs/release-gate.md)

```bash
vemo-shield-release --policy release-policy.json app-release.aab App.ipa > exposure-report.json
```

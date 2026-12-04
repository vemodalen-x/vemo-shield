# Vemo Shield

**在移动应用发布前发现误打包的模型、凭证和内部资源。**

Vemo Shield 在本地审计 Android APK/AAB 和 iOS IPA。它检测模型路径及文件头、内嵌凭证特征、签名材料和调试产物，也支持按项目配置禁止打包的路径。报告记录安装包 SHA-256、告警和扫描覆盖情况，供 CI 判断是否放行。运行只需 Python 3.10+。

[English](README.md) · [REA 验证方法](benchmark/README.md) · [实测结果 JSON](benchmark/results.json)

## 快速开始

在仓库根目录运行，替换为你自己的应用安装包。

```bash
python -m shield.mobile app-release.apk --fail-on-warning --deny-path '*/internal/*'
```

严格模式中，`0` 表示通过，`1` 表示发现敏感资产或扫描缺口，`2` 表示输入或参数错误。默认每个成员读取最多 8 MiB，累计最多 128 MiB，可通过 `--max-member-bytes` 和 `--max-total-bytes` 调整。可用 `python -m pip install .` 安装 `vemo-shield` 命令。

## REA 实测

REA 7.0.0 在两份基线样本中各列出 3 项测试资产，在移除这些资产后的样本中各列出 0 项。Vemo Shield 拦截了两份基线，通过了两份精简样本。REA/JADX 在前后两个 Android APK 中均识别到了 `MainActivity`。

Android 样本经 `apksigner` 验签。iOS 样本是用于静态资源检查的未签名 IPA 结构归档。结果覆盖这组样本的打包资产可见性，真机安装、iOS 签名和运行时行为待验证。

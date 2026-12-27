# Vemo Shield 桌面版 1.2 预览

新增「应用内资源」，供有源码的 Android 和 iOS 项目在构建前加密 JSON。生成的 shield.vsa 需配合应用内的读取代码编译和签名。独立资源密钥留在包外。详见仓库 docs/native.md。

## 打开应用

Windows x64 用户下载文件名含 Desktop 的 ZIP，核对 SHA256SUMS.txt 里的摘要，完整解压至可写目录，双击 VemoShield.exe。请保留旁边的 age 与 _internal 文件夹。无需安装 Python。需要 Microsoft Edge WebView2 Runtime。添加或验证发送方签名时还需支持文件签名的 OpenSSH 客户端。

## 先试一次本机加密和恢复

1. 点击「安装包审计」，选择自己的 APK、AAB 或 IPA。通过后可以继续加密。拦截时查看具体文件和原因，修正构建后重试。可以更换 JSON 审计策略。
2. 在「密钥管理」点击「生成新密钥」，将 recipient.key 保存到受保护的私人目录，做好备份。点击「用于本机加密」即可带入公钥。
3. 在「加密交付」核对安装包和公钥，点击「审计并加密」，选择新的 .age 文件名。
4. 在「解密恢复」选择该文件和同一份私钥，确认原包格式，建议输入从可信来源取得的 SHA-256，点击「解密并复审」，保存到新路径。
5. 对比原包和恢复件的 SHA-256，然后按原有平台流程验签和安装。加密保护存储与传输阶段，授权解密后可读取原包。

## 交付给其他人

收件人自己生成私钥，只把「复制公钥」得到的文本交给发送方。双方独立核对公钥。请勿把私钥发给对方。

普通 .age 文件支持原生 age 解密。需要确认发布者时，请勾选添加发送方签名，填写唯一构建编号并选择独立的 Ed25519 签名密钥。保留相邻的同名 .pub，并提前在 SSH agent 中解锁受保护的密钥。收件人在「解密恢复」中选择 .shield、可信公钥、预期构建编号及与发送方字节一致的策略。点击「仅验签」可以先验证交付件。解密还需收件人私钥。

## 处理范围

应用在本机处理所选文件。默认策略等同于附带的 release-policy.json。窗口保留最近十条检查记录，界面每份显示前一百项发现，导出 JSON 可查看完整列表和文件路径。关闭窗口后不保存历史。已有文件不会被覆盖。扫描结果只覆盖当前规则和读取范围，无法证明应用安全。真机安装和运行需另行验证。

## Desktop quick start

Extract the entire Windows x64 Desktop ZIP and open VemoShield.exe. Keep the age and _internal directories beside it. The UI is in Simplified Chinese. Select 安装包审计 to audit, 密钥管理 to generate the recipient key, 加密交付 to encrypt, and 解密恢复 to verify and recover. Share only the recipient public key. Signed bundles also require OpenSSH, a trusted Ed25519 public key, an expected build ID and matching policy bytes.

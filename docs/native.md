# Vemo Shield 1.2 · 应用内资源保护

本功能面向有权修改源码并重新构建应用的团队。Android 使用系统 JCA 读取加密资源，iOS 使用 CryptoKit。安装和启动仍由系统负责。示例启动时会显示 Resource locked，输入包外的资源密钥才显示受保护的消息。普通 .age 和 .shield 交付文件仍需先解密。现成的第三方 APK 或 IPA 无法通过改扩展名获得此功能。

![桌面核验示例](native.png)

## 使用桌面版

1. 打开「应用内资源」，选择一个 UTF-8 JSON 对象，文件上限 1 MiB。示例内容可用 `{"message":"仅授权用户可见的内容"}`。
2. 在构建目录外新建资源密钥，或选择已有的资源密钥。另行保管，避免同步到源码、日志、安装包、测试附件或公开下载区。
3. 生成 `shield.vsa`。只把该密文和平台读取代码加入应用。原始 JSON 留在构建输入目录外。
4. 编译并按平台规范签名。选择构建产物，点「核验包内资源」。更改内容或密钥后请重新生成密文并构建。
5. 用真机或模拟器安装应用。独立核对认证成功、错密钥拒绝、退出后重新锁定及实际业务功能。请勿把测试密钥当作生产密钥。

## CLI and native integration

Install from the repository with Python 3.10 or newer. In a shell, start with a fresh output directory.

```sh
python -m pip install ".[assets]"
vemo-shield-asset keygen resource.key
vemo-shield-asset protect source.json shield.vsa --key resource.key
# Build the app with the native reader and the encrypted resource.
vemo-shield-asset verify source.json App.apk --key resource.key
vemo-shield-asset verify source.json App.ipa --key resource.key
```

- Android projects can include [ShieldResource.java](../native/android/ShieldResource.java) and `app/src/main/assets/shield.vsa`. Pass an asset input stream and the 64-character hexadecimal access key to `ShieldResource.open`. Use a worker thread for large reads. The sample builds a signed APK with R8 optimization. An AAB can also be checked at `base/assets/shield.vsa`, but installation requires device APKs.
- On iOS, add [ShieldResource.swift](../native/ios/App/ShieldResource.swift) to the app target and add `shield.vsa` to Copy Bundle Resources. Call `ShieldResource.open(data, key: text)` after authentication. The expected archive location is `Payload/<App>.app/shield.vsa`. Use the correct team, bundle identifier and provisioning for the target devices. [Apple device distribution](https://developer.apple.com/documentation/xcode/distributing-apps-to-your-development-devices)
- Production apps should provision keys separately after authorization, avoid hardcoded secrets, and scope access to the data the user may view. The included example asks for a key each session. A recipient who can decrypt can observe the data. Keep high-value server logic off the client.

## Build the owned test apps

Run from the repository root. Each invocation needs a new output directory. The generated `access.key`, `source.json`, signing store, mapping and UI-test resources stay private. Only the encrypted app resource belongs in the app target. Android and iOS builds use independent random test keys.

```sh
python native/build.py android --out build/android-demo --jdk "$JAVA_HOME" \
  --tools "$ANDROID_HOME/build-tools/35.0.0" --android-jar "$ANDROID_HOME/platforms/android-35/android.jar"
```

Install `build/android-demo/ShieldDemo.apk` on a test device or emulator. It uses a fresh disposable signing certificate. Enter the contents of the matching `build/android-demo/access.key` to reveal the generated test message. Rebuilds with a different test certificate cannot update an existing installation signed by a previous key. The CI UI test uses an empty emulator only.

On a Mac with Xcode, XcodeGen and an installed iOS Simulator runtime, run `bash native/test_ios.sh`. It builds an unsigned iPhoneOS app for inspection and installs a simulator build for UI tests. The test reads its inputs from a separate UI test target. The unsigned archive cannot be installed on an iPhone. To prepare a device build, run `python3 native/build.py ios --out build/phone`, then run `xcodegen generate` inside `build/phone/ios`. Open ShieldDemo.xcodeproj, set your own signing team and unique bundle identifier, select the registered device and build. Export a signed archive via Xcode for distribution and verify that exact IPA. Do not redistribute the UI test bundle.

## Evidence and limits

- The format is four authenticated bytes `VSA1`, a fresh 12-byte nonce, AES-256-GCM ciphertext and a 16-byte tag. The resource key is independent of age and OpenSSH. Only authenticated bytes reach the JSON decoder.
- The asset verifier authenticates the packaged resource and compares its exact plaintext with the original. It checks direct ZIP members for a byte-for-byte copy of the complete original JSON, raw key or canonical uppercase/lowercase hexadecimal key. It rejects overly large inventories, members above 64 MiB and totals above 256 MiB. It does not detect every re-encoding, partial copy or nested representation. Also run the normal release audit.
- The native build check additionally searches decompressed members for the random demonstration message in UTF-8 and UTF-16. The app entry point and reader logic remain inspectable. Signature validation, installation and launch are separate checks. The demo performs no executable-code decryption or dynamic loading.

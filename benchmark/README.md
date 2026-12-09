# REA validation

## Installed signed delivery

The [signed delivery report](delivery-results.json) covers the two pinned upstream packages below and a project-built AAB. Run `python benchmark/verify_delivery.py --delivery /path/to/vemo-shield-delivery --age /path/to/age --samples /path/to/downloads --aab benchmark/out/protected.aab --summary benchmark/out/delivery-results.json` with OpenSSH on PATH. The runner uses temporary test keys, checks rejection of a mismatched build, and compares recovered bytes. Tests do not provision or launch an app.

## Audit fixtures

The benchmark uses project-owned synthetic material. Each baseline ships a GGUF-like header, a dummy credential and a rule file. Each asset-minimized variant omits these three files and keeps its public resource. The two Android APKs share a launcher activity and use a locally generated fixture key. Both APKs verified with Android SDK `apksigner` using v1, v2 and v3. The two unsigned AABs were built and validated with `bundletool 1.18.3`. The IPA-shaped archives represent resource layout only and contain no iOS executable or signing materials.

| Format | REA control assets, baseline → minimized | Vemo Shield, baseline → minimized |
| --- | --- | --- |
| Signed APK | 3 → 0 | Blocked → Passed |
| Validated AAB | 3 → 0 | Blocked → Passed |
| IPA resource archive | 3 → 0 | Blocked → Passed |

Container coverage, SHA-256, REA evidence IDs and finding categories are recorded for each fixture. A zero asset count requires a successful REA run with complete container-entry inventory. REA/JADX still listed the launcher class in both signed APKs. The gate passed the three-package minimized batch and blocked the mixed six-package batch. Device installation, runtime behavior and an iOS Mach-O were outside this benchmark. [Measured results](results.json)

## Reproduce

Use Android SDK Build Tools 35.0.0, an Android 35 platform JAR, JDK 21, Node.js supported by REA 7.0.0 and Python 3.10+. Install `rea-agents@7.0.0`, set `JAVA_HOME` to the JDK and set `REA_JADX_MCP_JAR` to the JADX 0.8.0 jar verified against REA's published checksum. For AABs, use `bundletool 1.18.3` and the Google Maven AAPT2 binary from `8.7.3-12006047`. [REA Android setup](https://github.com/morluto/rea/blob/main/docs/guides/android/android-analysis.md) · [Android App Bundle build tools](https://developer.android.com/build/building-cmdline) · [bundletool 1.18.3](https://github.com/google/bundletool/releases/tag/1.18.3)

```bash
python benchmark/build_fixtures.py --java-home /path/to/jdk \
  --build-tools /path/to/build-tools/35.0.0 --platform-jar /path/to/android-35/android.jar \
  --bundletool-jar /path/to/bundletool-all-1.18.3.jar --bundle-aapt2 /path/to/maven/aapt2
python benchmark/verify.py --include-aab --rea-entry /path/to/rea-agents/scripts/rea.mjs
```

The `--bundletool-jar`, `--bundle-aapt2` and `--include-aab` options extend the APK and IPA benchmark to AAB. The runner executes `inspect-artifact` on each package, checks the APK launcher with `inspect-android-package` and `search-android-classes`, and exercises the release gate on both batches. It retains raw JSON and a summary under `benchmark/out/`. A new signing key or build environment may change Android artifact hashes.

## Encrypted delivery with real release artifacts

Download `ApiDemos-debug.apk` and `termoso-0.12.1-ios.ipa` from the linked releases. The transfer benchmark verifies their upstream SHA-256 before sealing, then compares the bytes, audit and REA inventory after restoration and tests altered ciphertext, truncation, a wrong recipient key and a wrong expected digest. The original and restored APK are checked with Android SDK `apksigner`. The IPA probe checks the native iPhoneOS executable metadata and static package inventory. [Appium APK release](https://github.com/appium/android-apidemos/releases/tag/v6.0.18) · [Termoso IPA release](https://github.com/termoso/termoso/releases/tag/v0.12.1) · [Transfer results](transfer-results.json)

```bash
python benchmark/verify_transfer.py --samples /path/to/downloads \
  --age /path/to/age --rea-entry /path/to/rea-agents/scripts/rea.mjs \
  --java /path/to/java --apksigner /path/to/android-sdk/build-tools/35.0.0/lib/apksigner.jar \
  --summary benchmark/out/transfer-results.json
```

The verifier uses age and REA 7.0.0, and expects `age-keygen` beside `age`. Use `--transfer` with the installed console script to validate a built wheel. The sample apps are used locally, and only the evidence summary accompanies the Shield release.

The transfer benchmark also tests sealing with the default release policy and with deliberately reduced coverage. The default policy passed both packages. Setting `max_nested_depth` to `0` blocked the embedded `assets/HelloActivity.apk`, and setting `max_member_bytes` to `8388608` blocked on the Termoso executable. Both blocks preserved the existing rejection code and produced no envelope.

For a local memory comparison, both installed versions audited the same Termoso IPA with `max_member_bytes=32*1024*1024` on Windows and Python 3.10. Starting `tracemalloc` immediately before each `audit()` call measured a peak of 45.68 MiB on v0.5.1 and 2.02 MiB on `0.6.0.dev1`. Both calls scanned 19,698,464 bytes with complete coverage. The peak measures Python allocations tracked by `tracemalloc`.

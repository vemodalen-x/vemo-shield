# REA validation

The benchmark uses project-owned synthetic material. Each baseline ships a GGUF-like header, a dummy credential and a rule file. Each asset-minimized variant omits these three files and keeps its public resource. The two Android APKs share a launcher activity and use a locally generated fixture key. Both APKs verified with Android SDK `apksigner` using v1, v2 and v3. The IPA-shaped archives represent resource layout only and contain no iOS executable or signing materials.

| Probe | Baseline APK | Asset-minimized APK | Baseline IPA | Asset-minimized IPA |
| --- | --- | --- | --- | --- |
| REA control asset paths listed | 3 | 0 | 3 | 0 |
| Vemo Shield strict exit code | 1 | 0 | 1 | 0 |
| REA/JADX launcher class found | Yes | Yes | Outside probe | Outside probe |

Container coverage, SHA-256, REA evidence IDs and finding categories are recorded for each fixture. A zero asset count requires a successful REA run with complete container-entry inventory. The valid APKs were inspected statically. Device installation, runtime behavior and an iOS Mach-O were outside this benchmark. [Measured results](results.json)

## Reproduce

Use Android SDK Build Tools 35.0.0, an Android 35 platform JAR, JDK 21, Node.js supported by REA 7.0.0 and Python 3.10+. Install `rea-agents@7.0.0`, set `JAVA_HOME` to the JDK and set `REA_JADX_MCP_JAR` to the JADX 0.8.0 jar verified against REA's published checksum. [REA Android setup](https://github.com/morluto/rea/blob/main/docs/guides/android/android-analysis.md)

```bash
python benchmark/build_fixtures.py --java-home /path/to/jdk --build-tools /path/to/build-tools/35.0.0 --platform-jar /path/to/android-35/android.jar
python benchmark/verify.py --rea-entry /path/to/rea-agents/scripts/rea.mjs
```

The runner executes `inspect-artifact` for all four packages and runs `inspect-android-package` and `search-android-classes` on the APKs. It retains raw JSON and a summary under `benchmark/out/`. A new fixture signing key or Android build environment may change the APK SHA-256.

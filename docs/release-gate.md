# Mobile release gate

Install Vemo Shield with `python -m pip install .` and commit a policy file in the application repository. The standalone command accepts explicit APK, AAB and IPA paths. The report is written to standard output and contains the exact policy SHA-256, each scanned package SHA-256, coverage and findings with decisions. [Benchmark policy example](../benchmark/release-policy.json)

```json
{
  "schema_version": 1,
  "deny_paths": ["*/internal/*", "*/staging-config.json"],
  "approved_models": {},
  "max_member_bytes": 8388608,
  "max_total_bytes": 134217728
}
```

| Policy field | Behavior |
| --- | --- |
| `schema_version` | Required integer `1`. Unknown or duplicate fields produce an input error. |
| `deny_paths` | Case-insensitive globs matched against full package member paths. Defaults to an empty array. |
| `approved_models` | Maps an exact, case-sensitive member path to the lowercase SHA-256 of its uncompressed model bytes. Defaults to an empty object. |
| `max_member_bytes`, `max_total_bytes` | Positive byte limits for each member and each package. Defaults are shown above. |

Approve a model only after reviewing its bytes. For an AAB, include the module prefix in the exact member path, such as `base/assets/model.tflite`. An approval applies to a `model-asset` finding only when the member was read in full and the hash matches. A changed model, denied path, credential finding or incomplete scan still blocks the release. The report records `approved-model` and the observed model digest for each matched approval.

| Exit code | Batch result |
| --- | --- |
| `0` | Every package passes. |
| `1` | At least one package is blocked by findings or incomplete coverage. |
| `2` | The policy or a package could not be read or validated. A package error still allows the rest of the batch to be audited. |

## Android Gradle

Place the gate after building the release bundle and before Play upload. Adjust the AAB path to match the output of the variant being published. [Android command-line build documentation](https://developer.android.com/build/building-cmdline)

```bash
./gradlew :app:bundleRelease && vemo-shield-release --policy release-policy.json \
  app/build/outputs/bundle/release/app-release.aab > android-exposure.json
```

## iOS Xcode

Gate the exported IPA before uploading it. The release pipeline must use the same IPA for upload and retain the JSON alongside the build record.

```bash
vemo-shield-release --policy release-policy.json build/export/App.ipa > ios-exposure.json
```

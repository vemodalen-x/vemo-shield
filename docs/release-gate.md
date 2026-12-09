# Mobile release gate

Install Vemo Shield with `python -m pip install .` and commit a policy file in the application repository. The standalone command accepts explicit APK, AAB and IPA paths. The report is written to standard output and contains the exact policy SHA-256, each scanned package SHA-256, coverage and findings with decisions. [Benchmark policy example](../benchmark/release-policy.json)

```json
{
  "schema_version": 1,
  "deny_paths": ["*/internal/*", "*/staging-config.json"],
  "approved_models": {},
  "max_member_bytes": 33554432,
  "max_total_bytes": 134217728,
  "max_nested_depth": 1,
  "max_nested_bytes": 8388608
}
```

| Policy field | Behavior |
| --- | --- |
| `schema_version` | Required integer `1`. Unknown or duplicate fields produce an input error. |
| `deny_paths` | Case-insensitive globs matched against full package member paths. Defaults to an empty array. |
| `approved_models` | Maps an exact, case-sensitive member path to the lowercase SHA-256 of its uncompressed model bytes. Defaults to an empty object. |
| `max_member_bytes`, `max_total_bytes` | Positive byte limits for each member and each package. Defaults are shown above. |
| `max_nested_depth` | ZIP nesting levels inside the original package, from `0` to `8`. Defaults to `1`. A depth of `0` reports nested archives as uninspected. |
| `max_nested_bytes` | Positive limit on the saved byte size of each nested ZIP before it can be opened in memory. Defaults to 8 MiB. |

The nested settings and 32 MiB member default apply to the v0.6 development version. The base package and child archives share the byte and entry budgets. Bytes read at each layer are charged, including both the nested ZIP member and the bytes decompressed from its entries. Unsupported formats and exhausted budgets leave the affected path and reason in the JSON and block strict release. The coverage report counts inventories opened as `nested_archives_scanned` and unresolved nested archives as `nested_archives`.

Findings in child archives use paths such as `assets/resources.jar!/config/settings.json`. For an intentional nested model, put this exact path and its uncompressed SHA-256 in `approved_models`. The same syntax works with `deny_paths` globs. ZIP member names containing the literal `!/` separator are ambiguous and block the gate.

Approve a model only after reviewing its bytes. For an AAB, include the module prefix in the exact member path, such as `base/assets/model.tflite`. An approval applies to a `model-asset` finding only when the member was read in full and the hash matches. A changed model, denied path, credential finding or incomplete scan still blocks the release. The report records `approved-model` and the observed model digest for each matched approval.

| Exit code | Batch result |
| --- | --- |
| `0` | Every package passes. |
| `1` | At least one package is blocked by findings or incomplete coverage. |
| `2` | The policy or a package could not be read or validated. A package error still allows the rest of the batch to be audited. |

## Build directories and reports

Use one `--artifact-dir DIR` per fresh output folder. Each must contain at least one direct APK, AAB or IPA. Subdirectories are ignored. Package symlinks and non-files in the selection fail the gate. Use explicit filenames when a specific variant or format is required. Exit 2 covers failed discovery and report writes.

`--report NEW.json` also saves the result on blocks and input errors. Use an existing parent directory and a fresh name per run. An existing report stays untouched. Always check the current exit code before uploading and match each uploaded digest to this run.

## Android Gradle

Copy [shield.gradle](../examples/shield.gradle) to the project root, add `apply from: rootProject.file("shield.gradle")` in the app module's Groovy build file and run `./gradlew :app:shieldRelease -PshieldReport=android-42.json`. Adjust the bundle task and directory for flavored variants.

Place the gate after building the release bundle and before Play upload. Adjust the AAB path to match the output of the variant being published. [Android command-line build documentation](https://developer.android.com/build/building-cmdline)

```bash
./gradlew :app:bundleRelease && vemo-shield-release --policy release-policy.json \
  app/build/outputs/bundle/release/app-release.aab > android-exposure.json
```

## iOS Xcode

After export, run `sh examples/shield-export.sh release-policy.json build/export ios-42.json` with the [export script](../examples/shield-export.sh). Propagate its exit code before uploading.

Gate the exported IPA before uploading it. The release pipeline must use the same IPA for upload and retain the JSON alongside the build record.

```bash
vemo-shield-release --policy release-policy.json build/export/App.ipa > ios-exposure.json
```

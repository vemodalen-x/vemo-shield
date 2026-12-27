# Vemo Shield release history

| Version | Changes | Windows tests passed |
| --- | --- | --- |
| 1.1.0 | Chinese Windows desktop, recipient key generation, audit history, policy controls, signed and standard delivery | 44 |
| 1.0.0 | Stable CLI version reporting, bounded delivery directory parsing, streaming verification without ciphertext staging, installed-wheel benchmarks and Windows kit | 38 |
| 0.9.0 | Verify before decryption and repeat release policy checks before publishing plaintext | 36 |
| 0.8.0 | Signed delivery creation, expected build ID, policy digest and offline Ed25519 verification | 34 |
| 0.7.0 | Direct build folder discovery, create-only JSON reports and Gradle/Xcode integration examples | 30 |
| 0.6.0 | Bounded nested ZIP scan, streaming marker detection, Unicode collisions and ambiguous directory handling | 28 |

## Upgrading from 0.5.1

The existing audit, release and transfer commands and age files remain usable. Existing schema 1 policies can specify the previous 8 MiB member limit and set `max_nested_depth` to zero for conservative handling of nested archives. The new defaults scan up to 32 MiB per member, 128 MiB total and one nested ZIP level of up to 8 MiB per nested file. Keep a reviewed policy in source control. A release gate can change its decision when scan coverage changes.

Signed delivery adds a separate command and format. It requires OpenSSH and the pinned publisher key. The verification contract covers the signed fields and envelope. Store and device validation remain separate. [Guide](docs/delivery.md)

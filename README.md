# magpie-se-vault-poc

Standalone macOS proof-of-concept demonstrating **optional, zero-prompt at-rest credential encryption** for a Go + `cgo` `.app` bundle (with an external CLI symlink) using Apple's **Secure Enclave (`ML-KEM-1024`)** and **Data Protection Keychain**.

Built to validate the macOS integration mechanics proposed for [`yetone/magpie`](https://github.com/yetone/magpie) without adding daily Touch ID / password prompts or breaking existing CLI workflows.

## Architecture Tested

1. **Post-Quantum Hardware Key (`CryptoKit`):**
   - Generates a non-exportable `SecureEnclave.MLKEM1024.PrivateKey` using its default `AfterFirstUnlockThisDeviceOnly` access control (empty flags, so operations never trigger biometric UI prompts and work across menu-bar Launch at Login and user `LaunchAgent` sessions).
   - Calls `seKey.publicKey.encapsulate()` to establish a 32-byte (256-bit) symmetric key and a 1,568-byte `ML-KEM-1024` capsule.
2. **Data Protection Keychain Storage (`Security`):**
   - Stores `[1-byte version || 1568-byte capsule || seKey.dataRepresentation]` (`3,402 bytes` on Apple Silicon) in a single Data Protection Keychain item (`kSecUseDataProtectionKeychain: true`, `kSecAttrSynchronizable: false`, `kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`).
   - Queries set `kSecUseAuthenticationContext` with `LAContext.interactionNotAllowed = true` to guarantee zero unexpected UI dialogs.
   - macOS `secd` enforces the `.app` bundle's provisioned keychain access group silently, isolating the record from unsigned binaries and other signed apps running under the same macOS UID.
3. **Go `AES-256-GCM` Envelope + Recovery `.bak` Compatibility:**
   - Encrypts JSON configuration files (and `.bak` recovery siblings) atomically using the logical primary filename (e.g. `"providers.json"`) as AES-GCM Additional Authenticated Data (AAD), preventing cross-file ciphertext swapping while allowing `.bak` recovery to decrypt cleanly.
   - Fails closed whenever a `"magpieSealed": 1` record cannot be unlocked.

## Requirements

- Apple Silicon Mac running **macOS 26+**
- **Xcode 26+** signed into an Apple Developer team (with a local macOS wildcard development provisioning profile cached under `~/Library/Developer/Xcode/UserData/Provisioning Profiles`)
- **Go 1.25+**

## Run the Verification Suite

```sh
./build.sh
./verify.sh
```

`verify.sh` creates an isolated temporary directory, runs all six checks below, and deletes the temporary test Keychain item on exit:

1. **External CLI Symlink Resolution:** Executes `dist/bin/magpie-poc` (a symlink pointing outside the `.app` to `dist/magpie-poc.app/Contents/MacOS/poc`), confirming macOS resolves `Contents/embedded.provisionprofile` and grants Secure Enclave + Data Protection Keychain access.
2. **Zero-Prompt Enable & Seal:** Generates the `ML-KEM-1024` key, stores the Keychain item, preflights decapsulation, and encrypts `providers.json` and `providers.json.bak` (~30–43 ms total, 0 prompts).
3. **Fresh-Process Cold Unlock:** Spawns fresh CLI processes via the external symlink to decapsulate inside the Secure Enclave and decrypt both `providers.json` and `providers.json.bak` (~10–11 ms cold load, 0 prompts).
4. **Cross-File AAD Swap Rejection:** Copies encrypted `providers.json` to `caller-keys.json` and verifies AES-GCM authentication rejects it.
5. **Same-UID Isolation:** Verifies macOS `secd` blocks both an unsigned Go binary and (when a second team profile is available locally) a separately signed `.app` bundle running under the same macOS UID (`OSStatus -25300`, fail-closed).
6. **Clean Disable & Teardown:** Restores plaintext byte-for-byte and deletes the Data Protection Keychain item.

## Go + Swift Build Notes

- **Non-deprecated non-interactive Keychain queries:** Pass an `LAContext` with `interactionNotAllowed = true` via `kSecUseAuthenticationContext` (`kSecUseAuthenticationUIFail` is deprecated on macOS 11+).
- **Go 1.27+ `cgo` LTO section check:** `swiftc -emit-object` emits a `__LLVM,__swift_modhash` Mach-O section that Go's `cgo` LTO validator rejects in static archives. `build.sh` renames that section via `xcrun ld -r ... -rename_section __LLVM __swift_modhash __TEXT __swift_modhash` before `ar rcs`, allowing clean static linking even when compiling with `-target arm64-apple-macosx12.0` (gating `SecureEnclave.MLKEM1024` behind `#available(macOS 26.0, *)`).

## License

[MIT](LICENSE)

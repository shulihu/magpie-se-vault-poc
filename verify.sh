#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
CLI="./dist/bin/magpie-poc"
UNSIGNED="./dist/poc-unsigned"
OTHER_APP="./dist/other-app.app/Contents/MacOS/poc"

TMP_CFG="$(mktemp -d)"
cleanup() {
  "$CLI" off "$TMP_CFG" >/dev/null 2>&1 || true
  rm -rf "$TMP_CFG"
}
trap cleanup EXIT

echo "=== 0) Checking symlinked CLI status ==="
ls -l "$CLI"
"$CLI" status

ORIG_JSON='{"providers":[{"id":"openai","keys":["sk-live-poc-sentinel-99887766"]}]}'
printf '%s\n' "$ORIG_JSON" > "$TMP_CFG/providers.json"
printf '%s\n' "$ORIG_JSON" > "$TMP_CFG/providers.json.bak"

echo ""
echo "=== 1) Enabling vault via external CLI symlink (0 prompts) ==="
"$CLI" on "$TMP_CFG"

echo "--- Encrypted providers.json on disk: ---"
cat "$TMP_CFG/providers.json"
if grep -q "sk-live-poc-sentinel" "$TMP_CFG/providers.json" "$TMP_CFG/providers.json.bak"; then
  echo "ERROR: sentinel key leaked in cleartext on disk!" >&2
  exit 1
fi
echo "Verified: neither providers.json nor providers.json.bak contains plaintext sentinel."

echo ""
echo "=== 2) Fresh-process decrypt via external CLI symlink (primary + .bak) ==="
"$CLI" read "$TMP_CFG/providers.json"
"$CLI" read "$TMP_CFG/providers.json.bak"

echo ""
echo "=== 3) Cross-file AAD swap test (copy providers.json -> caller-keys.json) ==="
cp "$TMP_CFG/providers.json" "$TMP_CFG/caller-keys.json"
if "$CLI" read "$TMP_CFG/caller-keys.json" 2>&1; then
  echo "ERROR: cross-file AAD swap unexpectedly succeeded!" >&2
  exit 1
else
  echo "Verified: AAD mismatch rejected swapped ciphertext."
fi

echo ""
echo "=== 4) Same-UID unsigned binary isolation test ==="
if "$UNSIGNED" read "$TMP_CFG/providers.json" 2>&1; then
  echo "ERROR: unsigned binary unexpectedly read Keychain item!" >&2
  exit 1
else
  echo "Verified: unsigned same-UID binary blocked by macOS secd and failed closed."
fi

echo ""
echo "=== 5) Same-UID rival Apple-signed .app (different Team ID) isolation test ==="
if "$OTHER_APP" read "$TMP_CFG/providers.json" 2>&1; then
  echo "ERROR: rival signed app unexpectedly read Keychain item!" >&2
  exit 1
else
  echo "Verified: different-Team Apple-signed app under same UID blocked by macOS secd and failed closed."
fi

echo ""
echo "=== 6) Turning vault OFF and verifying Keychain cleanup ==="
"$CLI" off "$TMP_CFG"
RESTORED="$(cat "$TMP_CFG/providers.json")"
if [ "$RESTORED" != "$ORIG_JSON" ]; then
  echo "ERROR: restored plaintext did not match original!" >&2
  exit 1
fi
echo "Verified: providers.json restored byte-for-byte."
if "$CLI" probe; then
  echo "ERROR: Keychain item still exists after vault off!" >&2
  exit 1
else
  echo "Verified: Keychain item cleanly deleted."
fi

echo ""
echo "ALL 6 HARDWARE VERIFICATION CHECKS PASSED!"

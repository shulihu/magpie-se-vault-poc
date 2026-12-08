#!/bin/bash
set -euo pipefail

cd "$(dirname "$0")"
mkdir -p dist/bin

SDK_PATH="$(xcrun --show-sdk-path)"
SWIFT_LIB="$(dirname "$(xcrun --find swiftc)")/../lib/swift/macosx"

echo "1) Compiling Swift SecureEnclave.MLKEM1024 bridge -> libse_darwin.a"
xcrun swiftc -O -parse-as-library -target arm64-apple-macosx12.0 \
  -Xfrontend -module-abi-name -Xfrontend magpiese \
  -sdk "$SDK_PATH" -emit-object se_darwin.swift -o se_darwin_raw.o
# Rename __LLVM,__swift_modhash section that Go's cgo LTO scanner rejects
xcrun ld -r se_darwin_raw.o -rename_section __LLVM __swift_modhash __TEXT __swift_modhash -o se_darwin.o
ar rcs libse_darwin.a se_darwin.o
rm -f se_darwin_raw.o se_darwin.o

echo "2) Building Go + cgo binary"
CGO_ENABLED=1 \
CGO_LDFLAGS="-L$(pwd) -L${SWIFT_LIB}" \
  go build -trimpath -o dist/poc-unsigned .

# Auto-discover up to two distinct local Xcode macOS wildcard provisioning profiles + matching valid certs
eval "$(python3 - <<'PY'
import datetime, glob, hashlib, os, plistlib, re, subprocess, sys

sp = subprocess.check_output(["system_profiler", "SPHardwareDataType"], text=True)
udid = next((l.split(":", 1)[1].strip() for l in sp.splitlines() if "Provisioning UDID:" in l), "")

valid_Ids = set(re.findall(r'\b([0-9A-F]{40})\b.*"Apple Development:',
    subprocess.check_output(["security", "find-identity", "-v", "-p", "codesigning"], text=True)))

prof_dir = os.path.expanduser("~/Library/Developer/Xcode/UserData/Provisioning Profiles")
now = datetime.datetime.now(datetime.timezone.utc).replace(tzinfo=None)
found = {}
for p in sorted(glob.glob(os.path.join(prof_dir, "*.provisionprofile"))):
    raw = subprocess.check_output(["security", "cms", "-D", "-i", p], stderr=subprocess.DEVNULL)
    d = plistlib.loads(raw)
    exp = d.get("ExpirationDate")
    if exp and exp.replace(tzinfo=None) < now:
        continue
    if udid and udid not in d.get("ProvisionedDevices", []):
        continue
    ent = d.get("Entitlements", {})
    appid = ent.get("com.apple.application-identifier", "")
    teams = d.get("TeamIdentifier", [])
    if not teams or not appid.endswith(".*"):
        continue
    certs = [hashlib.sha1(c).hexdigest().upper() for c in d.get("DeveloperCertificates", [])]
    match = next((c for c in certs if c in valid_Ids), None)
    if match and teams[0] not in found:
        found[teams[0]] = (teams[0], match, p)

items = list(found.values())
if not items:
    sys.exit("No matching local Xcode macOS wildcard provisioning profile found")
print(f'TEAM_A="{items[0][0]}" CERT_A="{items[0][1]}" PROF_A="{items[0][2]}"')
if len(items) > 1:
    print(f'TEAM_B="{items[1][0]}" CERT_B="{items[1][1]}" PROF_B="{items[1][2]}"')
else:
    print('TEAM_B="" CERT_B="" PROF_B=""')
PY
)"

sign_bundle() {
  local app_dir="$1" app_name="$2" bundle_id="$3" team="$4" cert="$5" prof="$6"
  rm -rf "$app_dir"
  mkdir -p "$app_dir/Contents/MacOS"
  cp dist/poc-unsigned "$app_dir/Contents/MacOS/poc"
  cp "$prof" "$app_dir/Contents/embedded.provisionprofile"
  sed -e "s/@BUNDLE_ID@/${bundle_id}/g" -e "s/@APP_NAME@/${app_name}/g" Info.plist > "$app_dir/Contents/Info.plist"
  local ent_file="${app_dir}.entitlements"
  cat > "$ent_file" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>com.apple.application-identifier</key>
	<string>${team}.${bundle_id}</string>
	<key>com.apple.developer.team-identifier</key>
	<string>${team}</string>
	<key>com.apple.security.automation.apple-events</key>
	<true/>
	<key>keychain-access-groups</key>
	<array>
		<string>${team}.${bundle_id}</string>
	</array>
</dict>
</plist>
EOF
  codesign -f -s "$cert" -o runtime --entitlements "$ent_file" "$app_dir"
}

echo "3) Signing dist/magpie-poc.app (Hardened Runtime + Provisioning Profile)"
sign_bundle "dist/magpie-poc.app" "MagpieSEPoc" "com.yetone.magpie.se-poc" "$TEAM_A" "$CERT_A" "$PROF_A"
ln -sf "$(pwd)/dist/magpie-poc.app/Contents/MacOS/poc" dist/bin/magpie-poc

if [ -n "${TEAM_B:-}" ]; then
  echo "4) Signing dist/other-app.app (Second Team ID under same macOS UID)"
  sign_bundle "dist/other-app.app" "OtherSignedApp" "com.example.other-se-poc" "$TEAM_B" "$CERT_B" "$PROF_B"
fi

echo "Build complete!"

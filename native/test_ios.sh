#!/bin/bash
# Run from the repo root on a macOS host with a simulator runtime.
set -euo pipefail
python3 native/build.py ios
cd build/native/ios
xcodegen generate
xcodebuild -quiet -project ShieldDemo.xcodeproj -scheme ShieldDemo -configuration Release \
  -destination 'generic/platform=iOS' -derivedDataPath ../device CODE_SIGNING_ALLOWED=NO build
mkdir ../Payload
cp -R ../device/Build/Products/Release-iphoneos/ShieldDemo.app ../Payload/
(cd .. && zip -qr unsigned.ipa Payload)
python3 ../../../native/build.py inspect-ipa
device=$(xcrun simctl list devices available -j | python3 -c '
import sys, json
devices = json.load(sys.stdin)["devices"]
print(next(d["udid"] for runtime, group in reversed(list(devices.items())) if ".iOS-" in runtime
           for d in group if d["name"].startswith("iPhone") and "SE" not in d["name"]))')
xcrun simctl bootstatus "$device" -b
xcodebuild -quiet -project ShieldDemo.xcodeproj -scheme ShieldDemo -configuration Release \
  -destination "platform=iOS Simulator,id=$device" -derivedDataPath ../sim \
  -parallel-testing-enabled NO -only-testing:ShieldDemoUITests/UnlockTests/testUnlock test
echo "iOS Simulator installed and launched the app, rejected the wrong key, decrypted the resource and relocked."

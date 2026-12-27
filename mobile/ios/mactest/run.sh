#!/bin/sh
# GUIDETests on this Mac, without a simulator: the model and its texts against a fake core.
# Needs Generated/ (`cargo xtask mobile:ios`) for the Swift bindings. The Rust library is not linked:
# its symbols stay open and nothing here calls them. The tests touch neither the Keychain nor the user's folders.
set -eu
cd "$(dirname "$0")/.."
out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
frameworks="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/Library/Frameworks"
libs="$(xcrun --sdk macosx --show-sdk-platform-path)/Developer/usr/lib"
headers="$(ls -d Generated/GuideMobileCore.xcframework/*simulator*/Headers)"
arch="$(uname -m)-apple-macosx14.0"
mkdir -p "$out/GUIDETests.xctest/Contents/MacOS"

xcrun swiftc -target "$arch" -swift-version 5 -enable-testing -module-name GUIDE -emit-module -emit-library -I "$headers" \
  -emit-module-path "$out/GUIDE.swiftmodule" -o "$out/libGUIDE.dylib" -Xlinker -install_name -Xlinker "$out/libGUIDE.dylib" \
  GUIDE/Logic.swift GUIDE/AppModel.swift GUIDE/KeychainStore.swift mactest/Platform.swift Generated/guide_mobile_core.swift \
  -Xlinker -undefined -Xlinker dynamic_lookup -Xlinker -no_fixup_chains -suppress-warnings
xcrun swiftc -target "$arch" -swift-version 5 -module-name GUIDETests -emit-library -Xlinker -bundle -I "$out" -I "$headers" \
  -F "$frameworks" -I "$libs" -L "$libs" -framework XCTest -Xlinker -rpath -Xlinker "$frameworks" -Xlinker -rpath -Xlinker "$libs" \
  -o "$out/GUIDETests.xctest/Contents/MacOS/GUIDETests" GUIDETests/*.swift "$out/libGUIDE.dylib"
xcrun xctest "$out/GUIDETests.xctest"

#!/bin/bash
# Build SoyalLogger.app (universal: Apple Silicon and Intel, macOS 13+) and
# dist/SoyalLogger-<version>.zip for the Homebrew cask. Ad-hoc signed.
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
version="$(sed -n 's/^VERSION = "\(.*\)"$/\1/p' "$root/soyal_logger.py")"
build="$root/menubar/build"
app="$build/SoyalLogger.app"
rm -rf "$build" && mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"

for arch in arm64 x86_64; do
  xcrun swiftc -O -target "$arch-apple-macos13.0" \
    -o "$build/SoyalLoggerMenu-$arch" "$root/menubar/SoyalLoggerMenu.swift"
done
lipo -create -output "$app/Contents/MacOS/SoyalLoggerMenu" "$build"/SoyalLoggerMenu-arm64 "$build"/SoyalLoggerMenu-x86_64
rm "$build"/SoyalLoggerMenu-*

cp "$root/menubar/Info.plist" "$app/Contents/Info.plist"
/usr/libexec/PlistBuddy -c "Set :CFBundleShortVersionString $version" -c "Set :CFBundleVersion $version" "$app/Contents/Info.plist"
cp "$root/menubar/AppIcon.icns" "$app/Contents/Resources/AppIcon.icns"
cp "$root/LICENSE" "$app/Contents/Resources/LICENSE"

codesign --force --sign - "$app"
codesign --verify --strict "$app"

mkdir -p "$root/dist"
zip="$root/dist/SoyalLogger-$version.zip"
rm -f "$zip"
ditto -c -k --sequesterRsrc --keepParent "$app" "$zip"
shasum -a 256 "$zip"

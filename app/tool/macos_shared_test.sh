#!/bin/sh
# Builds and runs the checks of the code shared by the macOS app and its
# packet tunnel extension (macos/SharedTests): plain swiftc, no Xcode
# project, app, extension or VPN needed.
set -eu
here=$(cd "$(dirname "$0")/../macos" && pwd)
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT
swiftc -sdk "$(xcrun --show-sdk-path)" -o "$out/shared-tests" "$here/Shared/TunnelShared.swift" "$here/SharedTests/main.swift"
"$out/shared-tests"

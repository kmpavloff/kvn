#!/bin/sh
# Builds a kvn release into build/release/<version>/ (site/README.md):
#
#   kvn-<v>-android-arm64.apk, kvn-<v>-android-x86_64.apk   release-signed
#   kvn-<v>-cli-{macos,linux}-{arm64,amd64}.tar.gz           CLI + node agents
#   kvn-<v>-cli-windows-amd64.zip
#   SHA256SUMS, release.json
#
# Usage: tool/release.sh [VERSION] [--skip-android] [--allow-dirty]
#        tool/release.sh check-apk FILE...   print the signer, fail on the debug key
#
# The version is the content of the VERSION file; an argument must match
# it. The tree must be clean (git status shows nothing). --skip-android
# and --allow-dirty are for checking the script: the release is marked
# "draft" and the site generator refuses it.
#
# Android needs app/android/key.properties (storeFile, keyAlias) and the
# keystore password in KVN_ANDROID_KEYSTORE_PASSWORD (read by Gradle, never
# printed here). If app/android/release-signer.sha256 exists, the APKs'
# signing certificate must have that SHA-256.
#
# Env: ANDROID_HOME (as in the Makefile), KVN_XRAY_CACHE (xray archives for
# the APK, as for make app-android), KVN_RELEASE_DATE (YYYY-MM-DD, default
# today in UTC).
#
# Writes only build/ and the app's build outputs (never bin/); does not
# commit, tag or push.
set -eu

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"

ANDROID_HOME=${ANDROID_HOME:-/opt/homebrew/share/android-commandlinetools}
export ANDROID_HOME
debug_dn='CN=Android Debug'
pin_file=app/android/release-signer.sha256

die() {
  echo "release: $*" >&2
  exit 1
}

build_tool() {
  d=$(ls -d "$ANDROID_HOME"/build-tools/*/ 2>/dev/null | sort -V | tail -1)
  [ -n "$d" ] && [ -x "$d$1" ] || die "$1 not found in $ANDROID_HOME/build-tools (set ANDROID_HOME)"
  echo "$d$1"
}

# apk_signer FILE: prints the SHA-256 of the only signing certificate;
# fails on several signers, on the debug certificate and, if pinned, on
# another certificate.
apk_signer() {
  t=$(build_tool apksigner)
  out=$("$t" verify --print-certs "$1" 2>/dev/null) || die "$1: apksigner verify failed"
  n=$(printf '%s\n' "$out" | grep -c '^Signer #[0-9]* certificate DN:' || true)
  [ "$n" = 1 ] || die "$1: $n signers, expected one"
  dn=$(printf '%s\n' "$out" | sed -n 's/^Signer #1 certificate DN: //p')
  sum=$(printf '%s\n' "$out" | sed -n 's/^Signer #1 certificate SHA-256 digest: //p')
  case $dn in
  *"$debug_dn"*) die "$1 is signed with the Android debug key ($dn)" ;;
  esac
  printf '%s\n' "$sum" | grep -Eq '^[0-9a-f]{64}$' || die "$1: cannot read the certificate digest"
  if [ -f "$pin_file" ]; then
    pin=$(tr -d ' \n' < "$pin_file" | tr 'A-F' 'a-f')
    [ "$sum" = "$pin" ] || die "$1: signer $sum, expected $pin ($pin_file)"
  fi
  echo "$sum"
}

if [ "${1:-}" = check-apk ]; then
  shift
  [ $# -gt 0 ] || die "usage: tool/release.sh check-apk FILE..."
  for f in "$@"; do
    sum=$(apk_signer "$f")
    echo "$sum  $f"
  done
  [ -f "$pin_file" ] || echo "note: $pin_file does not exist, the signer is not pinned" >&2
  exit 0
fi

want=
skip_android=
allow_dirty=
for a in "$@"; do
  case $a in
  --skip-android) skip_android=1 ;;
  --allow-dirty) allow_dirty=1 ;;
  -*) die "unknown option $a" ;;
  *) [ -z "$want" ] || die "one version only"; want=$a ;;
  esac
done

[ -f VERSION ] || die "no VERSION file"
version=$(tr -d ' \n' < VERSION)
[ -z "$want" ] || [ "$want" = "$version" ] || die "VERSION says $version, not $want"

draft=
if [ -n "$skip_android" ] || [ -n "$allow_dirty" ]; then
  draft=-draft
  echo "release: draft (--skip-android/--allow-dirty): not for publishing" >&2
fi

if [ -n "$(git status --porcelain)" ]; then
  [ -n "$allow_dirty" ] || die "the tree is not clean (git status); commit or remove the changes"
  echo "release: the tree is not clean (--allow-dirty)" >&2
fi

commit=$(git rev-parse HEAD)
epoch=$(git log -1 --format=%ct HEAD)
date=${KVN_RELEASE_DATE:-$(date -u +%Y-%m-%d)}

out=build/release/$version
work=build/release-work/$version
partial=build/release/.$version.partial
[ ! -e "$out" ] || die "$out already exists (a published release is never rebuilt; remove it to retry)"
rm -rf "$work" "$partial"
mkdir -p "$work" "$partial"
trap 'rm -rf "$partial"' EXIT

go build -o "$work/release" ./tool/release
code=$("$work/release" versioncode "$version") || die "bad version $version in VERSION"

# Android preflight first: a missing key should fail before the long builds.
if [ -z "$skip_android" ]; then
  [ -f app/android/key.properties ] || die "app/android/key.properties is missing (release signing; site/README.md)"
  [ -n "${KVN_ANDROID_KEYSTORE_PASSWORD:-}" ] || die "KVN_ANDROID_KEYSTORE_PASSWORD is not set"
  build_tool apksigner > /dev/null
  build_tool aapt2 > /dev/null
  [ -f "$pin_file" ] || echo "release: $pin_file does not exist, the signer is not pinned" >&2
fi

echo "release: kvn $version (commit $commit, versionCode $code, date $date)"
go version

ldflags="-s -w -buildid= -X kvn/internal/version.Version=$version"

# Node agents, shipped next to the CLI in every archive.
for arch in amd64 arm64; do
  GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" \
    -o "$work/agents/kvn-agent-linux-$arch" ./cmd/kvn-agent
done
sed "s/@VERSION@/$version/" tool/release/cli-readme.txt > "$work/README.txt"

# The CLI (core/cmd/kvn: with the admin channel inside VLESS).
for target in darwin/arm64 darwin/amd64 linux/amd64 linux/arm64 windows/amd64; do
  goos=${target%/*}
  arch=${target#*/}
  os=$goos
  exe=kvn
  ext=tar.gz
  case $goos in
  darwin) os=macos ;;
  windows) exe=kvn.exe ext=zip ;;
  esac
  bin=$work/cli-$os-$arch/$exe
  (cd core && GOOS=$goos GOARCH=$arch CGO_ENABLED=0 go build -trimpath -ldflags "$ldflags" -o "../$bin" ./cmd/kvn)
  name=kvn-$version-cli-$os-$arch
  "$work/release" pack -o "$partial/$name.$ext" -dir "$name" -mtime "$epoch" \
    "$work/README.txt" -x "$bin" "$work/agents/kvn-agent-linux-amd64" "$work/agents/kvn-agent-linux-arm64"
  echo "release: $name.$ext"
done

signers=
if [ -z "$skip_android" ]; then
  apk_out=app/build/app/outputs/flutter-apk
  rm -f "$apk_out"/app-*-release.apk
  # The core is rebuilt so it carries this version (make app-android
  # alone would keep a newer build/mobile/kvn.aar from a dev build).
  make android VERSION="$version"
  make app-android VERSION="$version" XRAY=bundle \
    FLUTTER_ARGS="--build-name=$version --build-number=$code"
  aapt2=$(build_tool aapt2)
  first=
  for abi in arm64:arm64-v8a:2 x86_64:x86_64:4; do
    arch=${abi%%:*}
    rest=${abi#*:}
    dir=${rest%%:*}
    n=${rest#*:}
    src=$apk_out/app-$dir-release.apk
    [ -f "$src" ] || die "$src was not built"
    name=kvn-$version-android-$arch.apk
    cp "$src" "$partial/$name"
    sum=$(apk_signer "$partial/$name")
    [ -z "$first" ] || [ "$first" = "$sum" ] || die "the APKs have different signers"
    first=$sum
    badge=$("$aapt2" dump badging "$partial/$name" | head -1)
    want_badge="package: name='ru.fourqube.kvn.app' versionCode='$((n * 1000 + code))' versionName='$version'"
    case $badge in
    "$want_badge"*) ;;
    *) die "$name: $badge; expected $want_badge" ;;
    esac
    signers="$signers -signer $name=$sum"
    echo "release: $name (signer $sum)"
  done
fi

# shellcheck disable=SC2086 # $signers and $draft are lists of words
"$work/release" manifest -dir "$partial" -version "$version" -date "$date" -commit "$commit" $draft $signers

if [ -n "$(git status --porcelain)" ] && [ -z "$allow_dirty" ]; then
  echo "release: warning: the build changed tracked files:" >&2
  git status --short >&2
fi

mv "$partial" "$out"
trap - EXIT
rm -rf "$work"
rmdir build/release-work 2>/dev/null || true
echo "release: $out"

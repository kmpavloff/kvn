#!/bin/sh
# Fills app/assets/node/ with the files the app needs to set up servers
# (docs/M2.md, section 4.1): the kvn-agent binaries for both node
# architectures (gzip; the core accepts .gz in agent_dir) and, with
# XRAY=bundle, the pinned xray release archives for nodes (the core's
# xray_dir). With XRAY=download the archives are not bundled; the core
# downloads them from GitHub when a server is added (xray.prepare).
#
# Usage: tool/node_assets.sh   (from app/, normally via `make app-assets`)
# Env:   VERSION         version stamped into the agents (default 0.1.0-dev)
#        XRAY            bundle (default) or download
#        KVN_XRAY_CACHE  directory that already holds the archives
#                        (else they are downloaded once into build/xray/)
set -eu

app=$(cd "$(dirname "$0")/.." && pwd)
root=$(cd "$app/.." && pwd)
version=${VERSION:-0.1.0-dev}
xray=${XRAY:-bundle}
out=$app/assets/node
work=$root/build/app-assets

mkdir -p "$work" "$out/agents" "$out/xray"
find "$out/agents" "$out/xray" -type f ! -name .gitkeep -delete

for arch in amd64 arm64; do
  (cd "$root" && GOOS=linux GOARCH=$arch CGO_ENABLED=0 go build -trimpath \
    -ldflags "-s -w -X kvn/internal/version.Version=$version" \
    -o "$work/kvn-agent-linux-$arch" ./cmd/kvn-agent)
  gzip -9 -n -c "$work/kvn-agent-linux-$arch" > "$out/agents/kvn-agent-linux-$arch.gz"
done

case $xray in
download)
  echo "xray archives not bundled (XRAY=download)"
  exit 0 ;;
bundle) ;;
*)
  echo "XRAY must be bundle or download" >&2
  exit 2 ;;
esac

# The pinned release and digests live in internal/version/version.go.
vgo=$root/internal/version/version.go
xver=$(sed -n 's/^const Xray = "\(.*\)"$/\1/p' "$vgo")
cache=${KVN_XRAY_CACHE:-$root/build/xray/$xver}
mkdir -p "$cache"
for arch in amd64 arm64; do
  name=$(grep -A3 "\"$arch\": {" "$vgo" | sed -n 's/^[[:space:]]*Name:[[:space:]]*"\(.*\)",$/\1/p')
  sum=$(grep -A3 "\"$arch\": {" "$vgo" | sed -n 's/^[[:space:]]*SHA256:[[:space:]]*"\([0-9a-f]*\)",$/\1/p')
  if [ -z "$name" ] || [ -z "$sum" ]; then
    echo "cannot read the pinned xray asset for $arch from $vgo" >&2
    exit 1
  fi
  f=$cache/$name
  if [ ! -f "$f" ]; then
    url=https://github.com/XTLS/Xray-core/releases/download/v$xver/$name
    echo "downloading $url"
    curl -fL -o "$f.part" "$url"
    mv "$f.part" "$f"
  fi
  got=$(shasum -a 256 "$f" | cut -d' ' -f1)
  if [ "$got" != "$sum" ]; then
    echo "$f: sha256 $got, expected $sum" >&2
    exit 1
  fi
  cp "$f" "$out/xray/$name"
done
echo "bundled xray $xver archives"

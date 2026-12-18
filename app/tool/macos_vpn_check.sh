#!/bin/bash
# The macOS system VPN (docs/M2.md, 7.2) checked from outside the app, as
# the Android step was: a throwaway node in Docker (tool/it_node.sh), an
# admin CLI with a temporary home, the signed debug app with its packet
# tunnel extension, and checks that print PASS or FAIL.
#
#   tool/macos_vpn_check.sh build [--register-device]
#       Signed debug build with the system VPN (automatic signing,
#       KVN_SYSTEM_VPN=YES; the team comes from
#       macos/Runner/Configs/Signing.local.xcconfig). The first build
#       creates the development provisioning profiles
#       (-allowProvisioningUpdates); --register-device also lets Xcode
#       register this Mac in the team (-allowProvisioningDeviceRegistration),
#       which a development profile needs.
#   tool/macos_vpn_check.sh prepare [--lan]
#       Node, a download target only the node can reach, an invite; starts
#       the app with the invite (its data in a separate debug directory).
#       --lan: the node gets this Mac's LAN address instead of 127.0.0.1
#       (its VPN port is published there), so the extension's exclusion of
#       the node's address is exercised with a non-loopback address.
#       Then, by hand: accept the invite, press Connect, allow the VPN
#       configuration (the system dialog needs a person).
#   tool/macos_vpn_check.sh verify
#       The checks, against the running app and the installed configuration.
#   tool/macos_vpn_check.sh split
#       Split tunnelling (docs/M5.md, 17.9), with the VPN connected (after
#       prepare and Connect; verify ends with the VPN off, so run split
#       first or connect again). Network rules set with the CLI (a direct
#       host and an IP echo host: KVN_CHECK_DIRECT_HOST, default ya.ru, and
#       KVN_CHECK_ECHO_HOST, default api.ipify.org), then changes by hand in
#       the app: direct traffic leaves past the node, the rest goes through
#       it, rule changes apply without a reconnect, direct names are
#       resolved by the local network's resolver, no names in the logs. It
#       stops and asks when a person must press something.
#   tool/macos_vpn_check.sh cleanup
#       Stops the VPN, the app and the containers; removes the state.
#
# State and evidence: app/build/vpn-check/ (gitignored; throwaway
# credentials only). Nothing here needs sudo or changes system settings;
# the VPN configuration "kvn" stays in System Settings → VPN (remove it
# there).
#
# Why a target inside Docker: the node runs on this Mac, so its Internet
# traffic leaves through this Mac's routing table, which a full tunnel
# sends back into the tunnel (a loop). The target (192.0.0.130, on a
# Docker network) is reachable only from the node, so a download that
# succeeds went through the node, and the node's per-device counter grows
# by its size. The node's Reality dest is the same container (port 8443).
# The engine's DNS upstreams (DoH to 1.1.1.1, 8.8.8.8) are
# excluded from the tunnel for the same reason, by a debug-only argument
# the app passes to the extension (KvnTestExcludedRoutes).
set -u

root=$(cd "$(dirname "$0")/../.." && pwd)
app_dir=$root/app
state=$app_dir/build/vpn-check
ev=$state/evidence
app="$state/dd/Build/Products/Debug/kvn.app"
target_ip=192.0.0.130
target_net=192.0.0.128/26
test_excluded="1.1.1.1/32,1.0.0.1/32,8.8.8.8/32,8.8.4.4/32"
data_dir=it-vpncheck

fails=0
pass() { printf 'PASS  %s\n' "$*" | tee -a "$ev/summary.txt"; }
fail() { printf 'FAIL  %s\n' "$*" | tee -a "$ev/summary.txt"; fails=$((fails + 1)); }
info() { printf 'INFO  %s\n' "$*" | tee -a "$ev/summary.txt"; }
die() { echo "error: $*" >&2; exit 1; }

load_env() {
  [ -f "$state/env" ] || die "run prepare first"
  # shellcheck disable=SC1091
  . "$state/env"
}

# The node's xray archives: $KVN_XRAY_CACHE, else the app's bundled ones
# (make app-assets), else kvn downloads them from GitHub.
xray_cache=${KVN_XRAY_CACHE:-}
[ -n "$xray_cache" ] || ! ls "$app_dir"/assets/node/xray/Xray-linux-*.zip >/dev/null 2>&1 || xray_cache=$app_dir/assets/node/xray
kvn() { KVN_HOME="$state/home" KVN_XRAY_CACHE="$xray_cache" "$state/bin/kvn" "$@"; }

# The kvn VPN service (scutil): its ID, or empty.
service_id() {
  scutil --nc list | awk '/\[VPN:ru\.fourqube\.kvn\.app\]/ { for (i = 1; i <= NF; i++) if ($i ~ /^[0-9A-F-]{36}$/) { print $i; exit } }'
}
vpn_status() { scutil --nc status "$1" | head -1; }
wait_status() { # ID WANT SECONDS
  local i=0
  while [ "$(vpn_status "$1")" != "$2" ]; do
    i=$((i + 1))
    [ $i -le "$3" ] || return 1
    sleep 1
  done
}
ext_pid() { pgrep -f 'PacketTunnel.appex/Contents/MacOS/PacketTunnel' | head -1; }
utun_name() { ifconfig | awk '/^utun[0-9]+:/ { n = substr($1, 1, length($1) - 1) } /inet 172\.19\.0\.1 / { print n; exit }'; }
# Copies of the extension PlugInKit knows under its bundle ID (paths).
# It may launch any of them; one without the entitlements dies at start.
plugin_copies() { pluginkit -m -A -D -v -i ru.fourqube.kvn.app.tunnel 2>/dev/null | awk -F'\t' 'NF >= 4 { print $NF }'; }
check_plugins() {
  local others
  others=$(plugin_copies | grep -vxF "$app/Contents/PlugIns/PacketTunnel.appex")
  if [ -z "$others" ]; then
    pass "PlugInKit knows only this build's extension"
  else
    fail "other copies of the extension are registered (the system may launch one of them); delete those builds or run: pluginkit -r <path>:"
    printf '        %s\n' $others
  fi
}
route_if() { route -n get "$@" 2>/dev/null | awk '/interface:/ { print $2 }'; }
# Physical footprint of a process in KB (footprint(1): "Footprint: 12 MB").
footprint_kb() {
  footprint "$1" 2>/dev/null | awk '/Footprint:/ {
    for (i = 1; i < NF; i++) if ($i == "Footprint:") { v = $(i + 1); u = $(i + 2) }
    if (u == "MB") v *= 1024; else if (u == "GB") v *= 1048576; else if (u == "B") v /= 1024
    printf "%d\n", v; exit }'
}

# Device counters on the node (bytes this month): "up down".
usage_of_device() {
  kvn usage --json | python3 -c '
import json, sys
d = json.load(sys.stdin)
rows = d if isinstance(d, list) else (d.get("rows") or [])
up = sum(r.get("up", 0) for r in rows if r.get("device_id") == sys.argv[1])
down = sum(r.get("down", 0) for r in rows if r.get("device_id") == sys.argv[1])
print(up, down)' "$1"
}

download() { # URL [curl options...] -> bytes downloaded (0 on failure)
  local url=$1
  shift
  curl -s -o /dev/null --max-time 60 -w '%{size_download}' "$@" "$url" 2>/dev/null || true
}

cmd_build() {
  local reg=""
  [ "${1:-}" = --register-device ] && reg=-allowProvisioningDeviceRegistration
  mkdir -p "$state"
  grep -q '^DEVELOPMENT_TEAM = [A-Z0-9]\{10\}' "$app_dir/macos/Runner/Configs/Signing.local.xcconfig" 2>/dev/null ||
    die "no team: copy macos/Runner/Configs/Signing.local.xcconfig.example to Signing.local.xcconfig and fill it in"
  [ -f "$root/build/mobile/KvnTunnel.xcframework/Info.plist" ] || (cd "$root" && make apple) || die "make apple failed"
  (cd "$app_dir" && flutter build macos --debug --config-only >/dev/null) || die "flutter config failed"
  # shellcheck disable=SC2086
  xcodebuild -workspace "$app_dir/macos/Runner.xcworkspace" -scheme Runner -configuration Debug \
    -derivedDataPath "$state/dd" -allowProvisioningUpdates $reg \
    CODE_SIGN_STYLE=Automatic KVN_SYSTEM_VPN=YES build >"$state/build.log" 2>&1
  local rc=$?
  mkdir -p "$ev"
  : >"$ev/summary.txt"
  if [ $rc -ne 0 ]; then
    grep -E 'error:' "$state/build.log" | sort -u | sed 's/^/  /'
    die "build failed (log: $state/build.log)"
  fi
  local appex="$app/Contents/PlugIns/PacketTunnel.appex"
  for b in "$app" "$appex"; do
    local name
    name=$(basename "$b")
    codesign -d --entitlements - --xml "$b" 2>/dev/null | plutil -convert xml1 -o - - >"$ev/entitlements-$name.plist"
    if grep -q packet-tunnel-provider "$ev/entitlements-$name.plist" && grep -q 'ru.fourqube.kvn.app</string>' "$ev/entitlements-$name.plist"; then
      pass "$name: Network Extension and App Group entitlements"
    else
      fail "$name: entitlements (see $ev/entitlements-$name.plist)"
    fi
    [ -f "$b/Contents/embedded.provisionprofile" ] && pass "$name: provisioning profile embedded" || fail "$name: no provisioning profile"
  done
  codesign --verify --deep --strict "$app" 2>"$ev/codesign-verify.txt" && pass "codesign --verify --deep --strict" || fail "codesign verify ($ev/codesign-verify.txt)"
  pluginkit -a "$appex" 2>/dev/null
  check_plugins
  echo "app: $app"
}

cmd_prepare() {
  local lan=""
  [ "${1:-}" = --lan ] && lan=1
  [ -d "$app" ] || die "run build first"
  [ ! -f "$state/env" ] || die "a prepared run exists: cleanup first"
  mkdir -p "$state/bin" "$ev"
  : >"$ev/summary.txt"
  echo "building the CLI and agents into $state/bin ..."
  (cd "$root" && go build -o "$state/bin/kvn" ./cmd/kvn &&
    GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o "$state/bin/kvn-agent-linux-amd64" ./cmd/kvn-agent &&
    GOOS=linux GOARCH=arm64 CGO_ENABLED=0 go build -o "$state/bin/kvn-agent-linux-arm64" ./cmd/kvn-agent) || die "go build failed"

  local bind=127.0.0.1 address=127.0.0.1
  if [ -n "$lan" ]; then
    local ifc
    ifc=$(route -n get default 2>/dev/null | awk '/interface:/ { print $2 }')
    case $ifc in utun*) ifc=en0 ;; esac
    address=$(ipconfig getifaddr "$ifc") || die "no LAN address on $ifc"
    bind=$address
  fi
  echo "starting the node (Docker) ..."
  KVN_IT_VLESS_BIND=$bind "$app_dir/tool/it_node.sh" start >"$state/node.env" || die "node did not start"
  # shellcheck disable=SC1091
  . "$state/node.env"
  local id=${KVN_IT_CONTAINER#kvn-it-app-}
  local net=kvn-check-$id target=kvn-check-target-$id
  {
    cat "$state/node.env"
    echo "KVN_CHECK_NET=$net"
    echo "KVN_CHECK_TARGET=$target"
    echo "KVN_CHECK_ADDRESS=$address"
  } >"$state/env"
  docker network create --subnet "$target_net" "$net" >/dev/null || die "docker network"
  # The node's image (already built) has python3 and openssl. Port 8080:
  # the downloads. Port 8443: TLS 1.3 for the node's Reality "dest" (the
  # node connects to it during handshakes; a dest on the Internet would be
  # reached through this Mac's routing table, i.e. through the tunnel: a
  # loop that stalls every handshake).
  docker run -d --name "$target" --network "$net" --ip "$target_ip" --entrypoint sh "$KVN_IT_IMAGE" -c '
    mkdir -p /srv && head -c 8000000 /dev/urandom >/srv/8m && head -c 60000000 /dev/urandom >/srv/60m && cd /srv &&
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 -subj /CN=www.samsung.com \
      -addext subjectAltName=DNS:www.samsung.com -keyout /tmp/k.pem -out /tmp/c.pem >/dev/null 2>&1 &&
    exec python3 -c "
import http.server, ssl, threading
H = http.server.SimpleHTTPRequestHandler
threading.Thread(target=http.server.ThreadingHTTPServer((\"0.0.0.0\", 8080), H).serve_forever, daemon=True).start()
s = http.server.ThreadingHTTPServer((\"0.0.0.0\", 8443), H)
c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version = ssl.TLSVersion.TLSv1_3
c.load_cert_chain(\"/tmp/c.pem\", \"/tmp/k.pem\"); c.set_alpn_protocols([\"h2\", \"http/1.1\"])
s.socket = c.wrap_socket(s.socket, server_side=True); s.serve_forever()"' >/dev/null ||
    die "target container"
  docker network connect "$net" "$KVN_IT_CONTAINER" || die "docker network connect"

  echo "setting the node up with the CLI (temporary home) ..."
  kvn init --name vpncheck >"$state/init.log" 2>&1 || die "kvn init ($state/init.log)"
  printf '%s\n' "$KVN_IT_PASSWORD" | kvn server add --host 127.0.0.1 --port "$KVN_IT_SSH_PORT" --vless-port "$KVN_IT_VLESS_PORT" \
    --address "$address" --name node1 --sni www.samsung.com --dest "$target_ip:8443" --password-stdin --skip-upgrade --agent-dir "$state/bin" >"$state/server-add.log" 2>&1 ||
    die "server add ($state/server-add.log)"
  # The node runs on this Mac: whatever it sends to the Internet leaves
  # through this Mac's routing table, i.e. back into a full tunnel, and
  # every connection of the Mac's own background traffic would multiply in
  # a loop (seen: ~1000 node connections and the extension at 500 MB in
  # 30 s). So the node reaches only the engine's DoH upstreams (excluded
  # from the tunnel, KvnTestExcludedRoutes) and the Docker networks.
  docker exec "$KVN_IT_CONTAINER" sh -c 'gw=$(ip route | awk "/^default/ { print \$3 }") && ip route del default &&
    for ip in 1.1.1.1 1.0.0.1 8.8.8.8 8.8.4.4; do ip route add $ip via $gw; done' || die "node routes"
  kvn client add tester >"$state/client.log" 2>&1 || die "client add"
  kvn device add tester --name mac --invite >"$state/invite.log" 2>&1 || die "device add"
  local invite device
  invite=$(grep -o 'kvn://i/[A-Za-z0-9_-]*' "$state/invite.log" | head -1)
  [ -n "$invite" ] || die "no invite in $state/invite.log"
  device=$(kvn device list tester | awk 'NR > 1 && /mac/ { print $1; exit }')
  {
    echo "KVN_CHECK_DEVICE=$device"
    echo "KVN_CHECK_INVITE=$invite"
  } >>"$state/env"
  # From the node, the target answers (sanity of the setup).
  sleep 2
  if docker exec "$KVN_IT_CONTAINER" bash -c "exec 3<>/dev/tcp/$target_ip/8080 && printf 'HEAD /8m HTTP/1.0\r\n\r\n' >&3 && head -1 <&3" 2>/dev/null | grep -q 200; then
    pass "the node reaches the target $target_ip"
  else
    fail "the node does not reach the target $target_ip"
  fi
  [ "$(download "http://$target_ip:8080/8m" --max-time 5)" = 0 ] && pass "without the VPN this Mac does not reach the target" ||
    fail "this Mac reaches the target without the VPN: the download check would prove nothing"

  echo "starting the app ..."
  open -n -a "$app" --args -KvnDataDir "$data_dir" -KvnTestExcludedRoutes "$test_excluded"
  sleep 4
  open -a "$app" "$invite"
  cat <<EOF

Now, by hand (a person is needed for the system dialog):
  1. In the app: "Accept" the invite. The connection screen shows "Access is on";
     the Connect card has no "Test mode" label.
  2. Press "Connect". macOS asks: "kvn" would like to add VPN configurations → Allow
     (and your password or Touch ID if asked).
  3. The button turns into "Disconnect", the counters move; the menu bar/Control Center
     shows the VPN on.
Then run: tool/macos_vpn_check.sh verify   (keep the app open)
EOF
}

cmd_verify() {
  load_env
  mkdir -p "$ev"
  : >"$ev/summary.txt"
  local sid utun pid
  sid=$(service_id)
  [ -n "$sid" ] && pass "VPN configuration installed ($sid)" || { fail "no kvn VPN configuration (scutil --nc list)"; return; }
  scutil --nc list >"$ev/nc-list.txt"
  pgrep -f "$app/Contents/MacOS/kvn" >/dev/null && pass "the app runs" || fail "the app is not running (needed for the access checks)"
  check_plugins

  # Other VPNs whose routes are more specific than a default route win
  # over kvn's (AmneziaVPN, for one, uses 0/1 and 128.0/1).
  netstat -rn -f inet >"$ev/routes-before.txt"
  local others
  others=$(awk '($1 == "0/1" || $1 == "128.0/1") { print $NF }' "$ev/routes-before.txt" | sort -u | tr '\n' ' ')

  # 1. Connect (system-initiated, like Connect in the app after consent).
  if [ "$(vpn_status "$sid")" != Connected ]; then
    scutil --nc start "$sid"
  fi
  wait_status "$sid" Connected 30 && pass "connected (scutil --nc status)" || { fail "not connected: $(vpn_status "$sid")"; return; }
  scutil --nc status "$sid" >"$ev/nc-status-on.txt"
  sleep 2
  pid=$(ext_pid)
  [ -n "$pid" ] && pass "extension process runs (pid $pid)" || fail "no extension process"
  utun=$(utun_name)
  [ -n "$utun" ] && pass "TUN $utun has 172.19.0.1" || fail "no utun with 172.19.0.1"
  ifconfig "$utun" >"$ev/ifconfig-utun.txt" 2>&1
  grep -q 'mtu 1500' "$ev/ifconfig-utun.txt" && pass "MTU 1500" || fail "MTU (see ifconfig-utun.txt)"
  grep -q 'inet6 fd6b:766e::1 ' "$ev/ifconfig-utun.txt" && pass "IPv6 address on the TUN" || fail "no IPv6 address on the TUN"
  netstat -rn >"$ev/routes-on.txt"

  # 2. Routes: IPv4 and IPv6 default into the TUN, LAN direct, node excluded.
  local overridden=""
  [ "$(route_if 192.0.2.1)" = "$utun" ] && pass "IPv4 (192.0.2.1) → $utun" || fail "IPv4 (192.0.2.1) → $(route_if 192.0.2.1) (other VPN routes: ${others:-none})"
  if [ "$(route_if "$target_ip")" = "$utun" ]; then
    pass "route to the target → $utun"
  else
    fail "route to the target → $(route_if "$target_ip") (other VPN routes: ${others:-none})"
    overridden=1
  fi
  [ "$(route_if -inet6 2001:db8::1)" = "$utun" ] && pass "IPv6 default route → $utun" || fail "IPv6 → $(route_if -inet6 2001:db8::1)"
  local gw
  gw=$(awk '$1 == "default" && $NF ~ /^en/ { print $2; exit }' "$ev/routes-on.txt")
  if [ -n "$gw" ]; then
    [ "$(route_if "$gw")" != "$utun" ] && pass "LAN gateway $gw stays direct ($(route_if "$gw"))" || fail "LAN gateway $gw routed into the tunnel"
  fi
  if [ "$KVN_CHECK_ADDRESS" != 127.0.0.1 ]; then
    grep -E "^$KVN_CHECK_ADDRESS(/32)? " "$ev/routes-on.txt" >"$ev/node-route.txt"
    [ "$(route_if "$KVN_CHECK_ADDRESS")" != "$utun" ] && pass "node address $KVN_CHECK_ADDRESS not routed into the tunnel ($(route_if "$KVN_CHECK_ADDRESS"))" ||
      fail "node address routed into the tunnel"
  else
    info "node on 127.0.0.1: loopback is never tunnelled (run prepare --lan for a non-loopback address)"
  fi
  [ "$(route_if 1.1.1.1)" != "$utun" ] && pass "test-only exclusion of the node's DoH upstreams applied" ||
    fail "test exclusions missing: was the app started by prepare (KvnTestExcludedRoutes)?"

  # 3. The engine's sockets bypass the tunnel: its connections to the
  # node do not have the TUN's source address.
  lsof -nP -a -p "$pid" -i TCP >"$ev/ext-sockets.txt" 2>&1
  if grep -q 'ESTABLISHED' "$ev/ext-sockets.txt"; then
    grep -q '172\.19\.0\.1:' "$ev/ext-sockets.txt" && fail "the extension's sockets use the TUN" || pass "the extension's connections do not go into the TUN (ext-sockets.txt)"
  else
    info "no open extension connections yet (checked again after the download)"
  fi

  # 4. DNS: the system resolver is the TUN's DNS address, which only the
  # engine answers; lookups through the system resolver work.
  scutil --dns >"$ev/dns-on.txt"
  awk '/^resolver #1/,/^$/' "$ev/dns-on.txt" | grep -q 'nameserver\[0\] : 172.19.0.2' && pass "system resolver #1 is 172.19.0.2 (the TUN)" ||
    fail "resolver #1 is not the TUN's (dns-on.txt)"
  local a
  a=$(dig +time=5 +tries=2 +short @172.19.0.2 example.com A 2>&1 | tee "$ev/dig-tun.txt" | grep -E '^[0-9.]+$' | head -1)
  [ -n "$a" ] && pass "the engine answers DNS at 172.19.0.2 (example.com → $a)" || fail "no DNS answer at 172.19.0.2 (dig-tun.txt)"
  dscacheutil -q host -a name www.wikipedia.org >"$ev/dscacheutil.txt" 2>&1
  grep -q ip_address "$ev/dscacheutil.txt" && pass "system resolver lookup works through the tunnel" || fail "system lookup failed (dscacheutil.txt)"

  # 5. Traffic: a download only the node can serve, and the node's
  # per-device counter grows by its size.
  local before after got delta
  read -r _ before <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  got=$(download "http://$target_ip:8080/8m")
  [ "$got" = 8000000 ] && pass "downloaded 8000000 bytes from the target (only reachable through the node)" ||
    fail "download through the tunnel: $got bytes${overridden:+ (another VPN takes the route; disconnect it)}"
  if [ "$got" != 8000000 ] && [ -n "$utun" ]; then
    got=$(download "http://$target_ip:8080/8m" --interface "$utun")
    [ "$got" = 8000000 ] && info "bound to $utun the download works: the tunnel carries traffic, the routes are the problem"
  fi
  sleep 12 # the node updates its counters every 10 s
  read -r _ after <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  delta=$((after - before))
  echo "device down before=$before after=$after delta=$delta" >"$ev/usage-on.txt"
  [ "$delta" -ge 7800000 ] && pass "node counter of the device grew by $delta bytes" || fail "node counter grew by $delta bytes (usage-on.txt)"
  lsof -nP -a -p "$pid" -i TCP >>"$ev/ext-sockets.txt" 2>&1
  grep -q '172\.19\.0\.1:' "$ev/ext-sockets.txt" && fail "the extension's sockets use the TUN" || pass "the extension's sockets: none with the TUN's address"

  # 6. IPv6 does not leak past the tunnel (the node has no IPv6, so it fails).
  local code
  code=$(curl -6 -s -o /dev/null --max-time 8 -w '%{http_code}' https://ipv6.google.com/ 2>/dev/null)
  [ "$code" = 000 ] && pass "IPv6-only site unreachable with the VPN on (no leak)" || fail "IPv6 reached the site: HTTP $code"

  # 7. Memory of the extension: idle, and the peak during a 60 MB download.
  footprint "$pid" >"$ev/footprint-idle.txt" 2>&1 || true
  local idle rss_idle peak_fp=0 peak_rss=0 f r
  idle=$(footprint_kb "$pid")
  rss_idle=$(ps -o rss= -p "$pid" | tr -d ' ')
  download "http://$target_ip:8080/60m" >"$ev/download-60m.txt" &
  local dl=$!
  : >"$ev/footprint-load.txt"
  while kill -0 $dl 2>/dev/null; do
    f=$(footprint_kb "$pid")
    r=$(ps -o rss= -p "$pid" | tr -d ' ')
    echo "footprint_kb=${f:-} rss_kb=${r:-}" >>"$ev/footprint-load.txt"
    [ "${f:-0}" -gt $peak_fp ] && peak_fp=$f
    [ "${r:-0}" -gt $peak_rss ] && peak_rss=$r
    sleep 0.5
  done
  wait $dl
  info "extension memory (KB): idle footprint ${idle:-n/a}, RSS ${rss_idle:-n/a}; during a 60 MB download ($(cat "$ev/download-60m.txt") bytes): peak footprint $peak_fp, peak RSS $peak_rss"
  footprint "$pid" >"$ev/footprint-after.txt" 2>&1 || true

  # 8. Off: direct again; the target is unreachable; the counter stays.
  scutil --nc stop "$sid"
  wait_status "$sid" Disconnected 20 && pass "disconnected" || fail "did not disconnect: $(vpn_status "$sid")"
  sleep 2
  [ -z "$(utun_name)" ] && pass "TUN gone" || fail "TUN still there"
  [ "$(route_if 192.0.2.1)" != "$utun" ] && pass "IPv4 left the tunnel ($(route_if 192.0.2.1))" || fail "IPv4 still in the tunnel"
  scutil --dns >"$ev/dns-off.txt"
  grep -q '172.19.0.2' "$ev/dns-off.txt" && fail "the TUN's resolver is still configured" || pass "the TUN's resolver is gone"
  sleep 12 # the node's counter may still be catching up with the last download
  read -r _ before <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  got=$(download "http://$target_ip:8080/8m" --max-time 8)
  [ "$got" = 0 ] && pass "target unreachable with the VPN off" || fail "target reached with the VPN off ($got bytes)"
  sleep 12
  read -r _ after <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  echo "device down before=$before after=$after" >"$ev/usage-off.txt"
  [ "$after" = "$before" ] && pass "node counter unchanged with the VPN off" || fail "node counter changed with the VPN off ($before → $after)"
  code=$(curl -6 -s -o /dev/null --max-time 8 -w '%{http_code}' https://ipv6.google.com/ 2>/dev/null)
  info "IPv6-only site with the VPN off: HTTP $code (200: the IPv6 check above was meaningful on this network)"

  # 9. Paused: the app stops the tunnel and says why; system starts are
  # refused until the app sees access again.
  kvn client pause tester >"$ev/pause.log" 2>&1 || fail "kvn client pause"
  local t0
  t0=$(date '+%Y-%m-%d %H:%M:%S')
  scutil --nc start "$sid"
  if wait_status "$sid" Connected 30; then
    info "connected with the stale 'active' state; the app re-checks at once"
    wait_status "$sid" Disconnected 60 && pass "paused: the app stopped the tunnel" || fail "paused: the tunnel stayed on: $(vpn_status "$sid")"
  else
    info "start while paused did not connect: $(vpn_status "$sid")"
  fi
  sleep 2
  /usr/bin/log show --info --style compact --start "$t0" --predicate 'subsystem == "ru.fourqube.kvn.app"' >"$ev/log-pause.txt" 2>&1
  grep -q 'access lost: paused' "$ev/log-pause.txt" && pass "app log: access lost: paused" || fail "no 'access lost' in the app log (log-pause.txt)"
  t0=$(date '+%Y-%m-%d %H:%M:%S')
  scutil --nc start "$sid"
  sleep 8
  [ "$(vpn_status "$sid")" != Connected ] && pass "system start while paused refused by the extension" || fail "the extension started while paused"
  /usr/bin/log show --info --style compact --start "$t0" --predicate 'subsystem == "ru.fourqube.kvn.app"' >"$ev/log-refused.txt" 2>&1
  grep -q 'start failed: access_denied' "$ev/log-refused.txt" && pass "extension log: start failed: access_denied" || fail "no access_denied in the extension log (log-refused.txt)"
  kvn client resume tester >"$ev/resume.log" 2>&1 || fail "kvn client resume"
  # The app re-checks a stored "no access" when it starts: after a restart
  # of the app, system starts work again.
  osascript -e 'tell application id "ru.fourqube.kvn.app" to quit' >/dev/null 2>&1
  sleep 3
  t0=$(date '+%Y-%m-%d %H:%M:%S')
  open -n -a "$app" --args -KvnDataDir "$data_dir" -KvnTestExcludedRoutes "$test_excluded"
  sleep 12
  scutil --nc start "$sid"
  wait_status "$sid" Connected 30 && pass "after resume and an app restart, a system start connects" ||
    fail "after resume and an app restart the tunnel does not start: $(vpn_status "$sid")"
  [ "$(download "http://$target_ip:8080/8m")" = 8000000 ] && pass "traffic flows again after resume" || fail "no traffic after resume"
  scutil --nc stop "$sid"
  wait_status "$sid" Disconnected 20 || fail "did not disconnect at the end"

  # 10. Logs: no destinations, addresses or names of the test.
  /usr/bin/log show --info --style compact --last 30m --predicate 'subsystem == "ru.fourqube.kvn.app"' >"$ev/log-all.txt" 2>&1
  local leaks
  leaks=$(grep -cE "$target_ip|example\.com|wikipedia|ipv6\.google|$KVN_CHECK_ADDRESS|:$KVN_IT_VLESS_PORT([^0-9]|\$)|172\.19\.0\.2" "$ev/log-all.txt")
  [ "$leaks" = 0 ] && pass "app and extension logs name no destination or address ($(wc -l <"$ev/log-all.txt" | tr -d ' ') lines)" ||
    fail "the logs contain destinations or addresses ($leaks lines, log-all.txt)"

  echo
  [ $fails = 0 ] && echo "ALL PASSED" || echo "$fails FAILED"
  cat <<EOF

Still by hand (not scriptable without changing system settings):
  - Sleep the Mac with the VPN on, wake it: the VPN reconnects or stays on; a download works.
  - Wi-Fi off and on (or another network): the VPN comes back; a download works.
  - Disconnect from the menu bar / System Settings: the app says "The system turned the VPN off".
Evidence: $ev
EOF
}

# The extension's profile file in the App Group container (the team is
# part of its name); its contents are never printed.
tunnel_config() { ls ~/Library/Group\ Containers/*.ru.fourqube.kvn.app/tunnel-config.json 2>/dev/null | head -1; }
# The first physical interface the system lists (not a tunnel).
phys_if() { scutil --nwi | awk '/^Network interfaces:/ { for (i = 3; i <= NF; i++) if ($i !~ /^(utun|ipsec|ppp)/) { print $i; exit } }'; }
# Resolvers of interface $1 from the scoped DNS configuration.
phys_dns() {
  scutil --dns | awk -v ifc="$1" '/for scoped queries/ { s = 1 } s && /^resolver/ { n = 0; delete a } s && /nameserver\[/ { a[n++] = $3 }
    s && /if_index/ && index($0, "(" ifc ")") { for (i = 0; i < n; i++) print a[i]; exit }'
}
# Records the VPN status every half second into $2 until the file $2.stop
# appears: a rule change must never show anything but Connected.
watch_status() {
  local sid=$1 out=$2
  : >"$out"
  rm -f "$out.stop"
  while [ ! -f "$out.stop" ]; do
    vpn_status "$sid" >>"$out"
    sleep 0.5
  done
}
ask() { # TEXT: a person does something in the app, then presses Enter
  printf '\n>>> %s\n    then press Enter: ' "$1"
  read -r _ </dev/tty
}
# Waits until the extension's profile file changes (its checksum), up to
# $2 seconds; $1 is the checksum before.
wait_config_change() {
  local before=$1 i=0
  while [ "$(shasum "$(tunnel_config)" 2>/dev/null | cut -d' ' -f1)" = "$before" ]; do
    i=$((i + 1))
    [ $i -le "$2" ] || return 1
    sleep 1
  done
}
http_code() { curl -s -o /dev/null --max-time 10 -w '%{http_code}' "$@" 2>/dev/null; }

cmd_split() {
  load_env
  mkdir -p "$ev"
  : >"$ev/summary.txt"
  local direct=${KVN_CHECK_DIRECT_HOST:-ya.ru} echo_host=${KVN_CHECK_ECHO_HOST:-api.ipify.org}
  local sid pid utun ifc cfg sum t0 code
  sid=$(service_id)
  [ -n "$sid" ] || { fail "no kvn VPN configuration: prepare, accept the invite, Connect first"; return; }
  [ "$(vpn_status "$sid")" = Connected ] || { fail "the VPN is not connected: press Connect in the app first"; return; }
  pid=$(ext_pid)
  utun=$(utun_name)
  ifc=$(phys_if)
  cfg=$(tunnel_config)
  [ -n "$cfg" ] && pass "the extension's profile file is there" || { fail "no tunnel-config.json in the App Group container"; return; }
  info "physical interface: ${ifc:-none}; direct host: $direct; echo host: $echo_host"
  t0=$(date '+%Y-%m-%d %H:%M:%S')

  # 1. Everything through the VPN (no network rules): the stand's node has
  # no Internet, so a public host is unreachable through the tunnel.
  kvn routing clear >"$ev/split-clear.log" 2>&1
  code=$(http_code "https://$direct/")
  [ "$code" = 000 ] && pass "everything through the VPN: $direct unreachable (the node has no Internet)" ||
    info "everything through the VPN: $direct answered HTTP $code (a node with Internet: compare the echo addresses below)"
  local via_tunnel phys_ip
  via_tunnel=$(curl -s --max-time 10 "https://$echo_host/" 2>/dev/null)
  phys_ip=$(curl -s --max-time 10 --interface "$ifc" "https://$echo_host/" 2>/dev/null)
  [ -n "$phys_ip" ] && pass "the echo host answers on $ifc directly" || fail "the echo host does not answer on $ifc: pick another KVN_CHECK_ECHO_HOST"
  if [ -n "$via_tunnel" ] && [ "$via_tunnel" = "$phys_ip" ]; then
    fail "everything through the VPN, yet the echo host sees this Mac's own address"
  else
    pass "everything through the VPN: the echo host does not see this Mac's own address"
  fi

  # 2. The network's rules: "everything except", the two hosts direct.
  # They reach the app with the next profile (the refresh button, or the
  # app's own check every 5 minutes); the app rewrites the extension's
  # file and the extension restarts its engine in the same utun.
  sum=$(shasum "$cfg" | cut -d' ' -f1)
  kvn routing mode except >"$ev/split-rules.log" 2>&1 &&
    kvn routing add direct-check --action direct --entry "$direct" --entry "$echo_host" >>"$ev/split-rules.log" 2>&1 &&
    pass "network rules set: everything except $direct and $echo_host (direct)" || fail "kvn routing (split-rules.log)"
  watch_status "$sid" "$ev/split-status-1.txt" &
  ask "In the app press the refresh button (top right of the connection screen); the row then says \"What goes through the VPN: Everything except selected\""
  wait_config_change "$sum" 60 && pass "the app rewrote the extension's profile file" || fail "the extension's profile file did not change in 60 s"
  sleep 3
  touch "$ev/split-status-1.txt.stop"
  wait
  grep -vqx Connected "$ev/split-status-1.txt" && fail "the VPN status left Connected during the change (split-status-1.txt)" ||
    pass "the VPN stayed Connected during the change ($(wc -l <"$ev/split-status-1.txt" | tr -d ' ') samples)"
  [ "$(ext_pid)" = "$pid" ] && [ "$(utun_name)" = "$utun" ] && pass "same extension process and utun ($utun): no reconnect" ||
    fail "the extension or the utun changed (pid $pid -> $(ext_pid), $utun -> $(utun_name))"
  /usr/bin/log show --info --style compact --start "$t0" --predicate 'subsystem == "ru.fourqube.kvn.app"' >"$ev/log-split.txt" 2>&1
  grep -q 'tunnel.*reload' "$ev/log-split.txt" && pass "extension log: reload" || fail "no reload in the extension log (log-split.txt)"

  # 3. Direct past the node, the rest through it.
  local before after got
  sleep 12
  read -r _ before <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  code=$(http_code "https://$direct/")
  [ "$code" != 000 ] && pass "$direct (direct) answers HTTP $code" || fail "$direct (direct) does not answer"
  via_tunnel=$(curl -s --max-time 10 "https://$echo_host/" 2>/dev/null)
  [ -n "$via_tunnel" ] && [ "$via_tunnel" = "$phys_ip" ] && pass "the echo host (direct) sees this Mac's own address, as on $ifc" ||
    fail "the echo host (direct) sees another address or none"
  for _ in 1 2 3; do curl -s -o /dev/null --max-time 20 "https://$direct/" 2>/dev/null; done
  sleep 12
  read -r _ after <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  echo "device down before=$before after=$after" >"$ev/usage-split-direct.txt"
  [ $((after - before)) -lt 50000 ] && pass "node counter after direct traffic: +$((after - before)) bytes" ||
    fail "node counter grew by $((after - before)) bytes for direct traffic (usage-split-direct.txt)"
  before=$after
  got=$(download "http://$target_ip:8080/8m")
  sleep 12
  read -r _ after <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  [ "$got" = 8000000 ] && [ $((after - before)) -ge 7800000 ] && pass "the target behind the node (not in the list) went through it: +$((after - before)) bytes" ||
    fail "the target through the VPN: $got bytes, node counter +$((after - before))"
  lsof -nP -a -p "$(ext_pid)" -i >"$ev/ext-sockets-split.txt" 2>&1
  grep -q '172\.19\.0\.1:' "$ev/ext-sockets-split.txt" && fail "the extension's sockets use the TUN" || pass "the extension's sockets (direct ones too): none with the TUN's address"

  # 4. DNS: names of the direct list are resolved by the physical
  # network's resolver, names in no list through the tunnel (DoH through
  # the node). Without sudo the discriminator is the node's counter: 60
  # new names of each kind, the tunnel's cost the node bytes, the direct
  # ones (next to) none. Other traffic of this Mac through the node adds
  # noise, so a doubtful result is INFO; tcpdump below settles it.
  local dns a i up down b0 b1 b2 ddirect dtunnel
  dns=$(phys_dns "$ifc" | tr '\n' ' ')
  dig +time=5 +tries=1 @172.19.0.2 "kvncheck-$RANDOM.$direct" A >"$ev/dig-direct.txt" 2>&1
  grep -qE 'status: (NOERROR|NXDOMAIN)' "$ev/dig-direct.txt" && pass "a direct name gets an answer" || fail "no answer for a direct name (dig-direct.txt)"
  a=$(dig +time=5 +tries=2 +short @172.19.0.2 www.wikipedia.org A | grep -E '^[0-9.]+$' | head -1)
  [ -n "$a" ] && pass "a name in no list is answered (through the tunnel)" || fail "no answer for a name through the tunnel"
  sleep 12
  read -r up down <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  b0=$((up + down))
  for i in $(seq 60); do dig +time=3 +tries=1 @172.19.0.2 "kvncheck-$RANDOM$i.$direct" A >/dev/null 2>&1; done
  sleep 12
  read -r up down <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  b1=$((up + down))
  for i in $(seq 60); do dig +time=3 +tries=1 @172.19.0.2 "kvncheck-$RANDOM$i.wikipedia.org" A >/dev/null 2>&1; done
  sleep 12
  read -r up down <<<"$(usage_of_device "$KVN_CHECK_DEVICE")"
  b2=$((up + down))
  ddirect=$((b1 - b0))
  dtunnel=$((b2 - b1))
  echo "node bytes: 60 direct names +$ddirect, 60 tunnel names +$dtunnel" >"$ev/dns-split-usage.txt"
  if [ "$dtunnel" -gt $((2 * ddirect + 5000)) ]; then
    pass "DNS: 60 direct names cost the node +$ddirect bytes, 60 names through the tunnel +$dtunnel"
  else
    info "DNS: direct names +$ddirect bytes at the node, tunnel names +$dtunnel: not conclusive (other traffic?); use tcpdump below"
  fi
  info "the physical network's resolvers on $ifc: $(echo "$dns" | wc -w | tr -d ' ') address(es)"
  cat <<EOF
INFO  That only direct names reach the local network's resolver needs sudo, so by hand,
      in another terminal:  sudo tcpdump -ni $ifc -l port 53
      then:  dig @172.19.0.2 kvncheck-a1.$direct   and   dig @172.19.0.2 kvncheck-b2.wikipedia.org
      Expected: the first name shows up in tcpdump, the second never does.
EOF

  # 5. A change on the app's own screen with the VPN on: "Everything"
  # takes the direct list out of force at once; back again after.
  watch_status "$sid" "$ev/split-status-2.txt" &
  sum=$(shasum "$cfg" | cut -d' ' -f1)
  ask "In the app: \"What goes through the VPN\" -> \"Everything\""
  wait_config_change "$sum" 20 && pass "the app rewrote the profile file after the change on its screen" || fail "no new profile file after the change on the screen"
  sleep 2
  code=$(http_code "https://$direct/")
  [ "$code" = 000 ] && pass "everything through the VPN again: $direct unreachable" || info "$direct answered HTTP $code (a node with Internet?)"
  sum=$(shasum "$cfg" | cut -d' ' -f1)
  ask "In the app: back to \"As set by the network\""
  wait_config_change "$sum" 20 || fail "no new profile file after the second change"
  sleep 2
  code=$(http_code "https://$direct/")
  [ "$code" != 000 ] && pass "as set by the network again: $direct direct (HTTP $code)" || fail "$direct does not answer after the switch back"
  touch "$ev/split-status-2.txt.stop"
  wait
  grep -vqx Connected "$ev/split-status-2.txt" && fail "the VPN status left Connected (split-status-2.txt)" ||
    pass "the VPN stayed Connected through both changes"
  [ "$(ext_pid)" = "$pid" ] && pass "same extension process: no reconnect" || fail "the extension process changed"

  # 6. Memory of the extension with the rules, and the logs.
  info "extension footprint with the rules: $(footprint_kb "$(ext_pid)") KB"
  /usr/bin/log show --info --style compact --last 3h --predicate 'subsystem == "ru.fourqube.kvn.app"' >"$ev/log-split.txt" 2>&1
  grep -qE 'local dns \(start\): [0-9]+ addresses' "$ev/log-split.txt" &&
    pass "extension log: the local resolvers were read at start (a count only)" || fail "no 'local dns (start): N addresses' in the extension log"
  local leaks pat="$direct|$echo_host|kvncheck-|wikipedia"
  [ -n "$phys_ip" ] && pat="$pat|$phys_ip"
  for d in $dns; do pat="$pat|$d"; done
  leaks=$(grep -cE "$pat" "$ev/log-split.txt")
  [ "$leaks" = 0 ] && pass "logs name no site, list entry or resolver address" || fail "the logs contain names or addresses ($leaks lines, log-split.txt)"
  kvn routing clear >>"$ev/split-clear.log" 2>&1
  echo
  [ $fails = 0 ] && echo "ALL PASSED" || echo "$fails FAILED"
  cat <<EOF

Still by hand (network changes need a person), with the rules of step 2 set again:
  - Switch Wi-Fi to another network (or unplug and plug the cable): the log shows
    "local dns (network): N addresses"; $direct answers directly within seconds; the VPN stays on.
  - Sleep and wake: a direct name still resolves (the log says "local dns (wake)" only if the
    resolvers changed).
  - DNS set by hand (System Settings -> Network -> DNS) with the VPN on: "local dns (network)".
The network rules were cleared again (kvn routing clear). Evidence: $ev
EOF
}

cmd_cleanup() {
  local sid
  sid=$(service_id)
  [ -n "$sid" ] && scutil --nc stop "$sid" >/dev/null 2>&1
  osascript -e 'tell application id "ru.fourqube.kvn.app" to quit' >/dev/null 2>&1 || true
  if [ -f "$state/env" ]; then
    # shellcheck disable=SC1091
    . "$state/env"
    docker rm -f "$KVN_CHECK_TARGET" >/dev/null 2>&1
    "$app_dir/tool/it_node.sh" stop "$KVN_IT_CONTAINER" 2>/dev/null
    docker network rm "$KVN_CHECK_NET" >/dev/null 2>&1
  fi
  rm -rf "$state/home" "$state/bin" "$state/env" "$state/node.env" "$state"/*.log
  echo "cleaned up; evidence kept in $ev"
  [ -n "$sid" ] && echo "the VPN configuration 'kvn' stays installed: System Settings → VPN → kvn → (i) → Remove Configuration"
}

case ${1:-} in
build) shift; cmd_build "$@" ;;
prepare) shift; cmd_prepare "$@" ;;
verify) cmd_verify ;;
split) cmd_split ;;
cleanup) cmd_cleanup ;;
*)
  sed -n '2,51p' "$0" | sed 's/^# \{0,1\}//'
  exit 2
  ;;
esac

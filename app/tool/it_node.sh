#!/bin/sh
# Throwaway nodes for running the app against real servers: the
# integration tests' Docker "VPS" (test/vps/Dockerfile, provisioner
# packages pre-installed), SSH and the VPN port published on 127.0.0.1,
# root login with a random password, GitHub resolving to 127.0.0.1 inside
# (the app uploads xray itself).
#
#   tool/it_node.sh start              one node: prints KVN_IT_SSH_PORT,
#                                      KVN_IT_VLESS_PORT, KVN_IT_PASSWORD,
#                                      KVN_IT_CONTAINER, KVN_IT_IMAGE (shell syntax)
#   tool/it_node.sh start --nodes N    a cluster of N nodes on their own Docker
#                                      network (docs/M3.md, 10): the same names
#                                      with _1 .. _N (unsuffixed: node 1), and
#                                      KVN_IT_NETWORK
#   tool/it_node.sh wire ADDRESS CONTAINER...
#                                      after "server add --address ADDRESS" of every
#                                      node (and again after a container restart):
#                                      inside each container, ADDRESS:<VPN port of
#                                      another node> leads to that node on the
#                                      network, so the nodes reach each other at
#                                      the address in their records (DNAT)
#   tool/it_node.sh stop CONTAINER...  removes the containers, their images and
#                                      their kvn-it network
#
# KVN_IT_VLESS_BIND: the host address the VPN port is published on
# (default 127.0.0.1; SSH stays on 127.0.0.1). A LAN address of this Mac
# gives the node a non-loopback address (macos_vpn_check.sh). The Android
# emulator reaches 127.0.0.1 of this Mac as 10.0.2.2: add the servers with
# --address 10.0.2.2 and wire them with that address.
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)

rand() { od -An -N"$1" -tx1 /dev/urandom | tr -d ' \n'; }

# start_node SUFFIX [NETWORK]: one container; prints its variables.
start_node() {
  suffix=$1
  network=${2:-}
  id=$(rand 4)
  image=kvn-it-vps:app-$id
  container=kvn-it-app-$id
  packages=$(sed -n 's/^var Packages = \[\]string{\(.*\)}$/\1/p' "$root/internal/provision/provision.go" | tr -d '",')
  docker build -q --build-arg BASE=debian:12 --build-arg "PACKAGES=$packages" -t "$image" "$root/test/vps" >/dev/null
  vless_bind=${KVN_IT_VLESS_BIND:-127.0.0.1}
  free_port() { python3 -c 'import socket,sys; s=socket.socket(); s.bind((sys.argv[1],0)); print(s.getsockname()[1])' "${1:-127.0.0.1}"; }
  ssh_port=$(free_port)
  vless_port=$(free_port "$vless_bind")
  hosts=""
  for h in github.com api.github.com codeload.github.com objects.githubusercontent.com \
           release-assets.githubusercontent.com raw.githubusercontent.com; do
    hosts="$hosts --add-host $h:127.0.0.1"
  done
  net=""
  [ -z "$network" ] || net="--network $network"
  # shellcheck disable=SC2086
  docker run -d --name "$container" --hostname kvn-vps --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock $net \
    -p "127.0.0.1:$ssh_port:22" -p "$vless_bind:$vless_port:$vless_port" $hosts "$image" >/dev/null
  i=0
  until [ "$(docker exec "$container" systemctl is-active ssh.service 2>/dev/null)" = active ]; do
    i=$((i + 1))
    [ $i -lt 90 ] || { echo "sshd did not start" >&2; exit 1; }
    sleep 1
  done
  password=$(rand 16)
  printf 'root:%s\n' "$password" | docker exec -i "$container" chpasswd
  docker exec "$container" passwd -u root >/dev/null
  echo "KVN_IT_CONTAINER$suffix=$container"
  echo "KVN_IT_IMAGE$suffix=$image"
  echo "KVN_IT_SSH_PORT$suffix=$ssh_port"
  echo "KVN_IT_VLESS_PORT$suffix=$vless_port"
  echo "KVN_IT_PASSWORD$suffix=$password"
}

# vless_port CONTAINER: the published port other than SSH.
vless_port() {
  docker inspect -f '{{range $p, $c := .NetworkSettings.Ports}}{{$p}} {{end}}' "$1" | tr ' ' '\n' | sed -n 's|/tcp$||p' | grep -vx 22 | head -n1
}

case ${1:-} in
start)
  shift
  nodes=1
  if [ "${1:-}" = --nodes ]; then
    nodes=${2:?count}
  fi
  if [ "$nodes" -le 1 ]; then
    start_node ""
    exit 0
  fi
  network=kvn-it-net-$(rand 4)
  docker network create "$network" >/dev/null
  echo "KVN_IT_NETWORK=$network"
  n=1
  while [ $n -le "$nodes" ]; do
    out=$(start_node "_$n" "$network")
    echo "$out"
    [ $n -ne 1 ] || echo "$out" | sed 's/_1=/=/'
    n=$((n + 1))
  done
  ;;
wire)
  shift
  address=${1:?address}
  shift
  [ $# -ge 2 ] || { echo "wire needs two or more containers" >&2; exit 2; }
  for c in "$@"; do
    dnat=""
    peers=""
    for o in "$@"; do
      [ "$o" != "$c" ] || continue
      ip=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$o")
      port=$(vless_port "$o")
      dnat="$dnat
		ip daddr $address tcp dport $port dnat to $ip:$port"
      peers="${peers:+$peers, }$ip"
    done
    docker exec "$c" sh -c "sysctl -qw net.ipv4.conf.all.route_localnet=1 net.ipv4.conf.eth0.route_localnet=1"
    docker exec "$c" nft delete table ip kvnit_peers 2>/dev/null || true
    printf 'table ip kvnit_peers {\n\tchain out {\n\t\ttype nat hook output priority -100; policy accept;%s\n\t}\n\tchain post {\n\t\ttype nat hook postrouting priority 100; policy accept;\n\t\tip daddr { %s } masquerade\n\t}\n}\n' \
      "$dnat" "$peers" | docker exec -i "$c" nft -f -
  done
  ;;
stop)
  shift
  [ $# -ge 1 ] || { echo "stop needs a container" >&2; exit 2; }
  networks=""
  for c in "$@"; do
    img=$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null || true)
    for n in $(docker inspect -f '{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}' "$c" 2>/dev/null || true); do
      case $n in kvn-it-net-*) networks="$networks $n" ;; esac
    done
    docker rm -f "$c" >/dev/null 2>&1 || true
    [ -z "$img" ] || docker rmi -f "$img" >/dev/null 2>&1 || true
  done
  for n in $(echo "$networks" | tr ' ' '\n' | sort -u); do
    docker network rm "$n" >/dev/null 2>&1 || true
  done
  ;;
*)
  echo "usage: $0 start [--nodes N] | wire ADDRESS CONTAINER... | stop CONTAINER..." >&2
  exit 2 ;;
esac

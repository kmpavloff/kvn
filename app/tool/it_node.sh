#!/bin/sh
# A throwaway node for running the app against a real server: the
# integration tests' Docker "VPS" (test/vps/Dockerfile, provisioner
# packages pre-installed), SSH and the VPN port published on 127.0.0.1,
# root login with a random password, GitHub resolving to 127.0.0.1 inside
# (the app uploads xray itself).
#
#   tool/it_node.sh start   prints KVN_IT_SSH_PORT, KVN_IT_VLESS_PORT,
#                           KVN_IT_PASSWORD, KVN_IT_CONTAINER (shell syntax)
#   tool/it_node.sh stop CONTAINER
#
# KVN_IT_VLESS_BIND: the host address the VPN port is published on
# (default 127.0.0.1; SSH stays on 127.0.0.1). A LAN address of this Mac
# gives the node a non-loopback address (macos_vpn_check.sh).
set -eu

root=$(cd "$(dirname "$0")/../.." && pwd)

case ${1:-} in
start)
  id=$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')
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
  # shellcheck disable=SC2086
  docker run -d --name "$container" --hostname kvn-vps --privileged --cgroupns=private \
    --tmpfs /run --tmpfs /run/lock \
    -p "127.0.0.1:$ssh_port:22" -p "$vless_bind:$vless_port:$vless_port" $hosts "$image" >/dev/null
  i=0
  until [ "$(docker exec "$container" systemctl is-active ssh.service 2>/dev/null)" = active ]; do
    i=$((i + 1))
    [ $i -lt 90 ] || { echo "sshd did not start" >&2; exit 1; }
    sleep 1
  done
  password=$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')
  printf 'root:%s\n' "$password" | docker exec -i "$container" chpasswd
  docker exec "$container" passwd -u root >/dev/null
  echo "KVN_IT_CONTAINER=$container"
  echo "KVN_IT_IMAGE=$image"
  echo "KVN_IT_SSH_PORT=$ssh_port"
  echo "KVN_IT_VLESS_PORT=$vless_port"
  echo "KVN_IT_PASSWORD=$password"
  ;;
stop)
  c=${2:?container}
  img=$(docker inspect -f '{{.Config.Image}}' "$c" 2>/dev/null || true)
  docker rm -f "$c" >/dev/null
  [ -z "$img" ] || docker rmi -f "$img" >/dev/null
  ;;
*)
  echo "usage: $0 start | stop CONTAINER" >&2
  exit 2 ;;
esac

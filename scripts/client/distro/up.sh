#!/bin/sh
# up.sh <id> <family> <init>: start the systemd container of one distribution for the Linux script test (spec p7-admin-ops
# 13.8) on a network of its own, and print nothing else. The image is the one the job pulled: CTRLZ_DISTRO_IMAGE, pinned by
# tag and sha256 digest, and never fetched here (--pull never), so a tag that moved cannot change what the test judges.
#
# The container is privileged and shares the host's cgroup tree because systemd must be process 1 of it, which is how
# the distributions' own container tests run systemd. Nothing of the panel is in it and it holds no secret.
set -eu

id=$1
family=$2
init=$3
image=${CTRLZ_DISTRO_IMAGE:-}
net=ctrlz-distro-net
here=$(cd "$(dirname "$0")" && pwd)

case $image in
  *:*@sha256:????????????????????????????????????????????????????????????????) ;;
  *)
    echo "up: CTRLZ_DISTRO_IMAGE is not an image pinned by tag and sha256 digest" >&2
    exit 2
    ;;
esac
case $id in
  *[!a-z0-9.-]* | '')
    echo "up: bad distribution id" >&2
    exit 2
    ;;
esac

# The lab addresses of the test live on the host's loopback, outside this subnet, so the container reaches them through
# its gateway, the way a client reaches a resolver on another network.
if ! docker network inspect "$net" >/dev/null 2>&1; then
  docker network create --subnet 172.31.99.0/24 "$net" >/dev/null
fi

docker run -d --pull never --name "ctrlz-distro-$id" --network "$net" --privileged --cgroupns=host \
  --tmpfs /run --tmpfs /run/lock --tmpfs /tmp -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
  -v "$here/boot.sh:/boot.sh:ro" --stop-signal SIGRTMIN+3 --entrypoint sh "$image" /boot.sh "$family" "$init" >/dev/null

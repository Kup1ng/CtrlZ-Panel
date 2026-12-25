#!/bin/sh
# The host directories the worker of the Compose stack writes (deploy/compose/README.md: install -d -o 65532), made for a
# throw-away stack of CI (scripts/compose-smoke.sh, scripts/ci-web.sh step 10). Docker creates a missing bind-mount source as
# root, and the worker (65532) then cannot make raw/ and tables/ under /srv/ctrlz/catalog, so it exits at its first start.
# They are made the way an install makes them, by the placeholder image as root with one capability: no sudo on the host, and
# the same on any Docker host, a rootless one too, where the container's root is the daemon's own user.
#
# The image is the one the Compose file pins by digest for caddy-init, the one place that names it (round 16, admin-r16-9),
# as a literal with no variable to override it (round 17, admin-r17-6). The caller has it on the machine already: it is
# never pulled here.
#
#   scripts/compose-host-dirs.sh
set -eu
cd "$(dirname "$0")/.."
export MSYS_NO_PATHCONV=1
bb=$(awk '/^  caddy-init:/ {f=1; next} f && /^    image:/ {print $2; exit}' deploy/compose/docker-compose.yml)
[ -n "$bb" ] || { echo "compose-host-dirs: the Compose file has no image for caddy-init" >&2; exit 1; }
docker run --pull never --rm --user 0 --cap-drop ALL --cap-add CHOWN --network none -v /srv/ctrlz:/srv/ctrlz "$bb" \
  sh -c 'cd /srv/ctrlz && mkdir -p bundles catalog geoip inbox hostfw && chown 65532:65532 bundles catalog geoip inbox hostfw'

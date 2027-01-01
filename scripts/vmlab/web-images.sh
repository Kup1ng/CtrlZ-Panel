#!/bin/sh
# The two real dashboard images of the VM lab (VMLAB_WEB=real of lab-inputs.sh), built from the packages that are already
# installed in this checkout: web-deps.Dockerfile takes node_modules from the context, so neither build needs the HeroUI
# install credential or its CDN (p1-frontend 16.3). On GitHub the job `web-images` of vmlab.yml runs this as the user that
# tree code runs as; by hand, run `pnpm install` first.
#
#   web-images.sh TAG    builds ctrlz/web-panel:TAG and ctrlz/web-admin:TAG
#
# It saves and publishes nothing: both images hold compiled HeroUI Pro code, so where they go is the caller's to decide.
set -eu

tag=${1:-}
case $tag in
  '' | *[!A-Za-z0-9_.-]*) echo "web-images: usage: web-images.sh TAG" >&2; exit 2 ;;
esac
cd "$(dirname "$0")/../.."

deps=ctrlz/web-deps:ci
docker build -f deploy/docker/web-deps.Dockerfile -t "$deps" .
# web.Dockerfile takes the name as its first stage, and a name that is not on this machine would be looked up on Docker Hub.
docker image inspect "$deps" >/dev/null
for app in panel admin; do
  docker build -f deploy/docker/web.Dockerfile --build-arg APP="$app" --build-arg CTRLZ_VERSION="$tag" --build-arg DEPS_STAGE="$deps" -t "ctrlz/web-$app:$tag" .
done

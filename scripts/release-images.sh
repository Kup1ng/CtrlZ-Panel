#!/bin/sh
# Writes images/*.tar of a release (p6-ops 9.2) on the build machine: one archive per image, each carrying its
# local tag ctrlz/<name>:<version>, so that a server loads them and Compose, told pull_policy never by release.yml,
# starts from them. usage: release-images.sh RELEASE_BIN VERSION OUT_DIR
#
# RELEASE_BIN is the built ctrlz-release. It prints the plan: `built TAG` for an image this tree builds (ctrlz/panel,
# the two web images), which must exist already, and `pull REF TAG` for a third-party image, which is pulled by the
# digest docker-compose.yml pins and tagged. The plan stops before it prints a pull of an image that the owner was
# not told about (tools/release/sources.yaml), so nothing is fetched early (fixed rule 4).
set -eu
[ "$#" -eq 3 ] || { echo "usage: release-images.sh RELEASE_BIN VERSION OUT_DIR" >&2; exit 2; }
tool="$1"
version="$2"
out="$3"
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
mkdir -p "$out"

plan=$("$tool" images --compose deploy/compose/docker-compose.yml --version "$version" --sources tools/release/sources.yaml) || exit 1

printf '%s\n' "$plan" | while read -r verb arg1 arg2; do
  case "$verb" in
    built)
      tag="$arg1"
      docker image inspect "$tag" >/dev/null 2>&1 || { echo "release-images: $tag is not built on this machine" >&2; exit 1; }
      ;;
    pull)
      ref="$arg1"
      tag="$arg2"
      docker pull --platform linux/amd64 "$ref"
      docker tag "$ref" "$tag"
      ;;
    *)
      echo "release-images: an unknown line of the plan" >&2
      exit 1
      ;;
  esac
  file=$(printf '%s' "$tag" | tr '/:' '__')
  docker save --platform linux/amd64 -o "$out/$file.tar" "$tag"
done
echo "release-images: wrote $out"

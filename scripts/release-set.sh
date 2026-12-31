#!/bin/sh
# Writes the release set of p6-ops 9.1 on the build machine: the programs the owner takes beside panel-<version>.ctrlz,
# each with its .sha256, and server.sh. usage: release-set.sh RELEASE_BIN OUT_DIR
#
# RELEASE_BIN is the built ctrlz-release. It prints the plan (`set plan`: `build GOOS GOARCH PACKAGE NAME` and
# `copy PATH NAME`) and then judges the directory against the same list (`set seal`), so this file holds no list of its own.
# OUT_DIR must be empty or new. OUT_DIR/ctrlz-host is the file `ctrlz-release build panel --host-tool` takes, so the panel
# file and the set carry one host tool; `pack` writes panel-<version>.ctrlz beside them afterwards.
#
# `-tags=` overrides a GOFLAGS of the machine, so no build of a release carries a lab tag that would let the lab's test
# keys into a root; GOAMD64=v1 keeps a program of a newer build machine able to run on an old offline one.
set -eu
[ "$#" -eq 2 ] || { echo "usage: release-set.sh RELEASE_BIN OUT_DIR" >&2; exit 2; }
tool=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
mkdir -p "$2"
out=$(cd "$2" && pwd)
[ -z "$(ls -A "$out")" ] || { echo "release-set: $out is not empty" >&2; exit 1; }
cd "$(dirname "$0")/.."

plan=$("$tool" set plan) || exit 1

printf '%s\n' "$plan" | while read -r verb a b c d; do
  case "$verb" in
    build) CGO_ENABLED=0 GOOS="$a" GOARCH="$b" GOAMD64=v1 go build -trimpath -tags= -o "$out/$d" "$c" </dev/null ;;
    copy) cp "$a" "$out/$b" ;;
    *)
      echo "release-set: an unknown line of the plan" >&2
      exit 1
      ;;
  esac
done

"$tool" set seal --dir "$out"

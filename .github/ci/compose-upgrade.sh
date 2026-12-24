#!/bin/sh
# The upgrade and the rollback of the panel on a real Compose stack (T-354). The script that does it is the tree's own
# (scripts/compose-upgrade-smoke.sh, docs/specs/p7-admin-ops.md 13.4); this file builds what it needs and starts it as root.
#
# A job of its own and not two more steps of "compose smoke": the script wants the ports, the bridges and /srv/ctrlz for itself, and
# a red upgrade must not hide the verdict of the smoke.
#
# A tree cut before the lane landed has no such script. That is said on the run page and does not fail, for the reason written in
# catalog-scale.sh; drop that branch once the script is on main and the open lanes hold it.
#
# Run from the repository root, with Go set up.
set -eu
if [ ! -f scripts/compose-upgrade-smoke.sh ]; then
  echo "::warning title=upgrade on a real stack not run::this tree has no scripts/compose-upgrade-smoke.sh, so no upgrade and no rollback ran on a real Compose stack"
  exit 0
fi
sh .github/ci/build-image.sh
bin="$(mktemp -d)/ctrlz-release"
go build -o "$bin" ./cmd/ctrlz-release
sudo env CTRLZ_RELEASE_BIN="$bin" CTRLZ_IMAGE=ctrlz/panel:dev sh scripts/compose-upgrade-smoke.sh
echo "compose-upgrade: ok"

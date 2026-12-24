#!/bin/sh
# A backup, its rehearsal and a full restore of the panel on a real Compose stack (T-353). The script that does it is the tree's own
# (scripts/compose-restore-e2e.sh, docs/specs/p7-admin-ops.md 9.13); this file builds the image and starts it.
#
# A job of its own for the same reasons as compose-upgrade.sh: the script wants the ports, the bridges and /srv/ctrlz for itself, and a
# red restore must not hide the verdict of the smoke.
#
# It is started as the CI user and not with sudo: it builds its Go tools first and then re-runs itself as root.
#
# A tree cut before the lane landed has no such script. That is said on the run page and does not fail, for the reason written in
# catalog-scale.sh; drop that branch once the script is on main and the open lanes hold it.
#
# Run from the repository root, with Go set up.
set -eu
if [ ! -f scripts/compose-restore-e2e.sh ]; then
  echo "::warning title=restore on a real stack not run::this tree has no scripts/compose-restore-e2e.sh, so no backup and no restore ran on a real Compose stack"
  exit 0
fi
sh .github/ci/build-image.sh
CTRLZ_CI=1 CTRLZ_IMAGE=ctrlz/panel:dev sh scripts/compose-restore-e2e.sh
echo "compose-restore: ok"

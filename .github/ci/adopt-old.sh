#!/bin/sh
# The old development layout of the live panel, built and started on this runner (Plan.md D174, docs/specs/p7-panel-convert.md 11,
# lane OLDHOST). `ctrlz adopt` turns that layout into a release install, so every later proof of the conversion starts from it.
# The script that does it is the tree's own (scripts/adoptlab/old-layout.sh); this file names the old tree and runs it twice,
# because a second run on the same machine must rebuild nothing and find everything as it was.
#
# The old tree is the published snapshot of commit 09ed8b57, the one the live panel runs, which is in the history of main. It is
# named by its full hash and not by a branch, so nothing can move it; the script checks the hashes of four of its files as well.
#
# images.sh does not judge this job: the images are those of the old tree, pinned by digest in its own Compose file.
#
# A tree cut before the lane landed has no such script. That is said on the run page and does not fail, for the reason written in
# catalog-scale.sh; drop that branch once the script is on main and the open lanes hold it.
#
# Run from the repository root on a GitHub-hosted runner: the script replaces the firewall, chrony and Docker's settings.
set -eu
old=03c8d5872a07c8a74232581ba961082f5d8a0653
if [ ! -f scripts/adoptlab/old-layout.sh ]; then
  echo "::warning title=old layout not built::this tree has no scripts/adoptlab/old-layout.sh, so the old layout of the live panel was not built"
  exit 0
fi
for run in first second; do
  echo "::group::$run run"
  sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT sh scripts/adoptlab/old-layout.sh "$old"
  echo "::endgroup::"
done
echo "adopt-old: ok"

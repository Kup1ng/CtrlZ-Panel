#!/bin/sh
# T-158: the catalogue build at the size of D31, timed and measured. The test and the script that starts it are the tree's own
# (scripts/catalog-scale.sh, docs/specs/p6-catalog.md 17.6), reviewed together there; this file only decides what a tree without the
# script means. Branches cut before the lane landed do not hold it, and a new check that fails on their absence would redden every
# one of them (it happened with check 0c), so its absence is said on the run page and does not fail. Once the script is on main and
# the open lanes hold it, drop the branch below, so that a deleted script cannot pass in silence.
set -eu
if [ -f scripts/catalog-scale.sh ]; then
  exec sh scripts/catalog-scale.sh
fi
echo "::warning title=catalog scale not measured::this tree has no scripts/catalog-scale.sh, so the catalogue build was not run at the size of D31"

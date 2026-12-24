#!/bin/sh
# The whole window of `ctrlz adopt` on the old layout of the live panel, one group of cases per runner (Plan.md T-568,
# docs/specs/p7-panel-convert.md 11, job G). The tree's scripts/adoptlab/run.sh builds a lab release, converts the old layout with
# faults, and logs what it saw; internal/adoptlab judges the logs. This file decides nothing.
#
#   sh .github/ci/adopt.sh clean|faults-a|faults-b    (repository root, GitHub-hosted runner: the run converts the machine)
#
# The old tree is the published snapshot that adopt-old.sh names, by its full hash. A tree without the lab says so and passes, for
# the reason written in catalog-scale.sh.
#
# Nothing is uploaded: a red run prints the end of each log here, and only after a search for every secret value the run knew
# found none. Without that list, or with a value in the logs, nothing of them is printed.
set -eu
group=${1:-}
case $group in clean | faults-a | faults-b) ;; *) echo "usage: adopt.sh clean|faults-a|faults-b" >&2; exit 2 ;; esac
old=03c8d5872a07c8a74232581ba961082f5d8a0653
if [ ! -f scripts/adoptlab/run.sh ]; then
  echo "::warning title=conversion not run::this tree has no scripts/adoptlab/run.sh, so ctrlz adopt was not run on the old layout"
  exit 0
fi
logs=$RUNNER_TEMP/adoptlab
tools=$RUNNER_TEMP/adopt-tools
secrets=$RUNNER_TEMP/adopt-secrets
bash scripts/adoptlab/run.sh build "$tools"
ran=0
sudo --preserve-env=GITHUB_ACTIONS,RUNNER_ENVIRONMENT bash scripts/adoptlab/run.sh run "$group" "$old" "$logs" "$tools" "$secrets" || ran=$?
if [ -d "$logs" ]; then sudo chown -R "$(id -u):$(id -g)" "$logs"; fi
judged=0
CTRLZ_ADOPTLAB=1 CTRLZ_ADOPTLAB_LOGS=$logs CTRLZ_ADOPTLAB_GROUP=$group CTRLZ_ADOPTLAB_SECRETS=$secrets \
  go test -count=1 -timeout 20m -run '^TestAdoptLab$' -v ./internal/adoptlab || judged=$?
if [ "$ran" = 0 ] && [ "$judged" = 0 ]; then
  echo "adopt $group: ok"
  exit 0
fi
echo "adopt $group: the run ended $ran, the judge $judged"
if [ ! -s "$secrets" ] || grep -rqFf "$secrets" "$logs"; then
  echo "adopt $group: the logs are not printed, because they were not shown to be free of secret values"
  exit 1
fi
# A line of a log may look like a workflow command; one space in front makes it text.
find "$logs" -type f | sort | while IFS= read -r f; do
  echo "::group::${f#"$logs"/}"
  tail -n 120 "$f" | cut -c1-600 | sed 's/^::/ ::/'
  echo "::endgroup::"
done
exit 1

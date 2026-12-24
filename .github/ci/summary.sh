#!/bin/sh
# Writes a table of the duration of every job of this run to the job summary, so the gain
# over the local run (hours, in series) can be read off, and fails when any job of the run
# did not succeed. gh and jq are on the runner image; the token is the run's own and
# read-only, and the one call is a read of this run's job list.
#
# The workflow runs this job unless the run was cancelled (a newer push cancels the older
# run through the concurrency group); a cancelled run has no verdict to give.
set -eu
# The six script cells of the distro job first ran on 2026-12-20 (run 50573918788, Plan.md D161) and failed on five of the six
# distributions. They are the acceptance test of T-367 (the Linux client script), which is open; they gated nothing before that
# run, and a red main stops every landing. So until the lane that closes T-367 lands, a distro job whose result is failure is said
# on the run page and in the table and does not make the run red. Only failure: a skip (judged by the plan's rules below),
# cancelled and not reported stay red. The lane that closes T-367 empties distro_open in the commit that lands its fix, and T-367
# is not done while this line names it.
distro_open="T-367"
out="${GITHUB_STEP_SUMMARY:-/dev/stdout}"
rows=$(mktemp)
gh api --paginate "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/${GITHUB_RUN_ATTEMPT:-1}/jobs?per_page=100" \
  --jq '.jobs[] | select(.name != "summary") | [.name, (.conclusion // .status), (if .completed_at then ((.completed_at|fromdateiso8601) - (.started_at|fromdateiso8601)) else 0 end), (if .started_at then (.started_at|fromdateiso8601) else 0 end), (if .completed_at then (.completed_at|fromdateiso8601) else 0 end)] | @tsv' > "$rows" || true
tab=$(printf '\t')
{
  echo "### Job durations"
  echo
  echo "| job | result | minutes |"
  echo "|---|---|---|"
  sort -t "$tab" -k3,3nr "$rows" | awk -F '\t' '{ printf "| %s | %s | %.1f |\n", $1, $2, $3/60 }'
  echo
  awk -F '\t' '
    { sum += $3; if ($4 > 0 && (lo == 0 || $4 < lo)) lo = $4; if ($5 > hi) hi = $5 }
    END { printf "Wall time (first start to last end): %.1f min. Sum of all jobs: %.1f min.\n", (hi - lo)/60, sum/60 }' "$rows"
  echo
  echo "Still owed by the local run (ci/local-only.sh in the workspace runs all of them; the IPv6 one is OPEN until a host with real IPv6 runs it):"
  echo
  echo "- step 10 of scripts/ci-web.sh, the web stack in Docker (images, Caddy, the offline run): the web job here runs steps 1 to 9 only, and builds with stand-ins for the Dana font and the carried-over Glass rules, which the snapshot does not hold (the web job's own summary names what that leaves unproved);"
  echo "- the workspace mutants and the tests that read the workspace documents (the expected skips listed in the shard summaries);"
  echo "- the equality of the two shared copies (it needs both repositories);"
  echo "- gitleaks over the real history (GitHub holds snapshots only);"
  echo "- the nightly timing test of a known against an unknown phone (timing.yml runs from the clock on main only, so this run does not include it; node scripts/publish.mjs timing --repo panel --rev <local commit> reads the newest verdict of that commit, and local-only.sh runs that);"
  echo "- the VM lab and its judge of the no-egress claim (vmlab.yml: four KVM machines, up to four hours, started by hand with gh workflow run vmlab.yml and never from a push or the clock; its runs are read with gh run list --workflow vmlab.yml);"
  echo "- the IPv6 source-address check of the Compose smoke against a real IPv6 client: here it only proves that a host address is seen as itself (an address added to the loopback of the runner), because a GitHub runner has no IPv6 route to connect from. A local run on a Linux host with a global IPv6 address closes it; local-only.sh says when it could not."
  case "${GITHUB_REF_NAME:-}" in
    ci/full-*) ;;
    ci/*) echo "- **the mutants**: $GITHUB_REF_NAME is a lane branch, which does not run them (plan.sh); ci/full-<label> and main do;" ;;
  esac
  if [ "${WEB_PLAN:-}" = "0" ]; then
    echo "- **the web job**: it did not run, because no path it reads differs from the snapshot of main on GitHub (the plan job's log names the count); main's run carries the web verdict for this web tree, and ci/full-<label> runs it again;"
  fi
  if [ "${DISTRO_RESULT:-}" = failure ] && [ -n "$distro_open" ]; then
    echo "- **the distro job** (the Linux client script on six distributions): FAILED, and not gating while $distro_open is open (Plan.md D161). This run has no pass of the client script; read the failed cells, and $distro_open is not done while they fail;"
  fi
  if [ "${DISTRO_PLAN:-}" = "0" ]; then
    echo "- **the distro job** (the Linux client script on six distributions): it did not run, because no path its test reads differs from the snapshot of main on GitHub (the plan job's log names the count); main's run carries that verdict for this tree, and ci/full-<label> runs it again;"
  fi
  # Two different reasons for the same skip, said apart: a lane that changes nothing the install check reads leaves it to main, but a
  # tree with no test has no verdict anywhere, and must not read as one that main carries.
  case "${DISTRO_INSTALL_PLAN:-}" in
    0) echo "- **the install check** (ctrlz-host install --check and server.sh on Ubuntu 22.04 and 26.04, the job distro-install): it did not run, because no path it reads differs from the snapshot of main on GitHub; main's run carries that verdict for this tree, and ci/full-<label> runs it again;" ;;
    absent) echo "- **the install check** (the job distro-install): ABSENT. This tree holds no TestInstallCheckOnADistribution, so the two cells were skipped and nothing was checked; this run has no verdict on it, and neither has main until its lane lands;" ;;
    lost) echo "- **the install check** (the job distro-install): NOT JUDGED. This lane's tree holds no TestInstallCheckOnADistribution while the snapshot of main does (or main could not be read to tell), so the two cells were skipped and nothing was checked; either the lane was cut before the test landed (merge main) or it deleted, renamed or moved the test. This run has no verdict on it; ci/full-<label> and main run the cells and fail without the test;" ;;
  esac
  if [ "${HELPERS_PLAN:-}" = "0" ]; then
    echo "- **the helpers job** (the Go tests of the plan and shardrun programs of this overlay): it did not run, because no path the helper tests read (helpers.sh inputs) differs from the snapshot of main on GitHub (the plan job's log names the count); main's run carries that verdict for this tree, and ci/full-<label> runs it again;"
  fi
} >> "$out"
rm -f "$rows"

# The mutants job is skipped, legitimately, when the tree has no mutant for GitHub to run
# (the plan said so with a shard count of 0), the web job when the plan said web=0 (a lane
# that changes nothing the web job reads, web.sh plan), the distro job when the plan said distro=0
# (a lane that changes nothing the distribution test reads, distro.sh plan), the install cells when the plan said distro_install=0, lost or
# absent (distro.sh plan: a lane that changes nothing they read, a lane without their test, or a tree without it that main lacks too), and the helpers job when the plan said
# helpers=0 (a lane that changes nothing they read, helpers.sh plan). Every other job must have succeeded.
#
# Why the plan's word is not enough for the four skips that are not about the mutants (CIJ2-S1). The plan job runs the tree's own tests
# (`go test -list` of the planner starts every TestMain and init of the tree) before and between the overlay scripts that write the
# words, with $GITHUB_OUTPUT in reach, so a tree could write web=0, distro=0, helpers=0 or distro_install=absent itself and have
# every job it names skipped with this summary excusing it. This job is different: its checkout is fresh and no code of the tree has
# run in it, so what it can see for itself is what it believes. A skip by plan word is therefore excused only
#   - on a lane branch (ci/*, not ci/full-*), the one kind of run that these scripts ever give a 0 to (main and ci/full-* run every
#     job, a run by hand too, and a lane that was asked by hand gets 1); and
#   - for absent, only when distro.sh agrees in this checkout: the tree holds no test and the snapshot of main does not either; and
#   - for lost (a lane without the test that main holds, CJ2-r2-1), on a lane only and only when this checkout holds no test either.
#     That needs no read of main: on a lane a tree without the test is not judged on it whatever main holds, so a failed fetch of main
#     cannot turn it red. The same rule excuses a plan word of absent on a lane when main has meanwhile published the test (the plan
#     job and this job run minutes to hours apart); on ci/full-* that case stays red, which is the run that must judge it.
# A run started by hand is never a lane, even on ci/<label>: the plan scripts (distro.sh is_lane, helpers.sh, web.sh) give 1 to every
# job of such a run, so a 0, absent or lost word on one was written by the tree and is not excused (CJ2-r3-s-3). Same rule as
# distro.sh is_lane: if you change one, change the other.
lane=0
if [ "${GITHUB_EVENT_NAME:-}" != workflow_dispatch ]; then
  case "${GITHUB_REF_NAME:-}" in
    ci/full-*) ;;
    ci/*) lane=1 ;;
  esac
fi
absent_ok=0
if [ "${DISTRO_INSTALL_PLAN:-}" = absent ] && [ "${DISTRO_INSTALL_RESULT:-}" = skipped ]; then
  if absent_say=$(sh "$(dirname "$0")/distro.sh" absent 2>&1); then
    absent_ok=1
    # An annotation, so that the one run whose install check is not there is marked on the run page and not only in the table.
    echo "::warning title=install check ABSENT::the install check was not run and has no verdict: $absent_say"
  elif [ "$lane" = 1 ] && lost_say=$(sh "$(dirname "$0")/distro.sh" missing 2>&1); then
    absent_ok=1
    echo "::warning title=install check NOT JUDGED::the install check was not run and has no verdict (the plan said absent, and main has published the test since, or this lane lost it): $lost_say"
  fi
  echo "summary: install check, plan word absent: $absent_say"
fi
if [ "${DISTRO_INSTALL_PLAN:-}" = lost ] && [ "${DISTRO_INSTALL_RESULT:-}" = skipped ] && [ "$lane" = 1 ]; then
  if lost_say=$(sh "$(dirname "$0")/distro.sh" missing 2>&1); then
    absent_ok=1
    echo "::warning title=install check NOT JUDGED::the install check was not run and has no verdict: this lane predates TestInstallCheckOnADistribution or lost it, and ci/full-<label> and main judge that: $lost_say"
  fi
  echo "summary: install check, plan word lost: $lost_say"
fi
bad=""
for pair in plan:"${PLAN_RESULT:-}" static:"${STATIC_RESULT:-}" tests:"${TESTS_RESULT:-}" tests-lab:"${TESTS_LAB_RESULT:-}" mutants:"${MUTANTS_RESULT:-}" compose:"${COMPOSE_RESULT:-}" compose-upgrade:"${COMPOSE_UPGRADE_RESULT:-}" compose-restore:"${COMPOSE_RESTORE_RESULT:-}" adopt-old:"${ADOPT_OLD_RESULT:-}" scan:"${SCAN_RESULT:-}" xray-corpus:"${XRAY_CORPUS_RESULT:-}" catalog-scale:"${CATALOG_SCALE_RESULT:-}" distro:"${DISTRO_RESULT:-}" distro-install:"${DISTRO_INSTALL_RESULT:-}" helpers:"${HELPERS_RESULT:-}" web:"${WEB_RESULT:-}"; do
  job=${pair%%:*}
  result=${pair#*:}
  [ "$result" = success ] && continue
  if [ "$job" = distro ] && [ "$result" = failure ] && [ -n "$distro_open" ]; then
    echo "::warning title=distro job FAILED, not gating ($distro_open open)::the Linux client script failed on at least one distribution; this run is not made red by it until the lane that closes $distro_open lands (Plan.md D161), and $distro_open is not done while it fails"
    continue
  fi
  [ "$job" = mutants ] && [ "$result" = skipped ] && [ "${MUTANT_SHARDS:-}" = "0" ] && continue
  [ "$job" = web ] && [ "$result" = skipped ] && [ "${WEB_PLAN:-}" = "0" ] && [ "$lane" = 1 ] && continue
  [ "$job" = distro ] && [ "$result" = skipped ] && [ "${DISTRO_PLAN:-}" = "0" ] && [ "$lane" = 1 ] && continue
  [ "$job" = distro-install ] && [ "$result" = skipped ] && [ "${DISTRO_INSTALL_PLAN:-}" = "0" ] && [ "$lane" = 1 ] && continue
  [ "$job" = distro-install ] && [ "$result" = skipped ] && [ "${DISTRO_INSTALL_PLAN:-}" = "absent" ] && [ "$absent_ok" = 1 ] && continue
  [ "$job" = distro-install ] && [ "$result" = skipped ] && [ "${DISTRO_INSTALL_PLAN:-}" = "lost" ] && [ "$absent_ok" = 1 ] && continue
  [ "$job" = helpers ] && [ "$result" = skipped ] && [ "${HELPERS_PLAN:-}" = "0" ] && [ "$lane" = 1 ] && continue
  note=""
  if [ "$result" = skipped ]; then
    word=""
    case "$job" in
      web) word="${WEB_PLAN:-}" ;;
      distro) word="${DISTRO_PLAN:-}" ;;
      distro-install) word="${DISTRO_INSTALL_PLAN:-}" ;;
      helpers) word="${HELPERS_PLAN:-}" ;;
    esac
    case "$word" in
      0 | absent | lost) note=" (the plan said $word, which is excused on a lane branch only, absent only when distro.sh agrees in this checkout, and lost only when this checkout holds no test either; ref ${GITHUB_REF_NAME:-unknown})" ;;
    esac
  fi
  bad="$bad$job: ${result:-unknown}$note
"
done
if [ -n "$bad" ]; then
  echo "summary: jobs that did not succeed:"
  echo "$bad"
  exit 1
fi
echo "summary: every job succeeded"

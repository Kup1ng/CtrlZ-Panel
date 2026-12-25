#!/bin/sh
# The job "helpers" (D147 gap, CI patch of 2026-12-18): the Go tests of the two overlay programs, plan and shardrun, which stand
# beside them as .github/ci/plan/main_test.go and .github/ci/shardrun/main_test.go.
#
#   plan                    (plan job, called by plan.sh) helpers=1 or helpers=0 on $GITHUB_OUTPUT: does this run carry the job
#   inputs                  reads changed paths on stdin and prints those the job reads (the rule of plan, testable on its own)
#   run [overlay [module]]  copy both programs and their tests into a scratch module and run them; overlay is the directory that
#                           holds plan/ and shardrun/ (default: the directory of this script) and module the directory whose
#                           go.mod and go.sum name gopkg.in/yaml.v3 (default: the root of the checkout)
#
# Why a scratch module. The programs are run by path (go run ./.github/ci/plan), and .github is a dot directory, so the Panel's
# ./... never lists them and no shard of the tests job compiles their tests. The scratch module needs only gopkg.in/yaml.v3 (the
# planner's parser), at the version and with the go.sum of the tree under test, so the tests judge the same parser the run uses.
#
# Why the proxy is on for one call and off for the rest. A runner has no module cache (the job restores none, as the other proofs
# that nothing else makes), so the one module is downloaded with `go mod download` from the module proxy and held to go.sum, and
# everything after it (vet, list, test) runs with GOPROXY=off: a test that reached for the network would fail instead of fetching.
# The proxy is named without ",direct", so a module the proxy lacks is an error and not a fetch from the module's own host.
# CTRLZ_HELPERS_GOPROXY=off makes the download offline too, for a machine whose module cache already holds the module (run.sh of
# ci/github/tests, the owner's run).
#
# What proves that the tests ran. go test prints "[no tests to run]" for the shardrun package although its tests ran (one of them
# runs a child go test that prints that warning), so the package line proves nothing. One "--- PASS: <name>" line for every func
# Test that go itself lists in every test file fails the job when a test was renamed, skipped, deleted or never reached (CI review
# round 7, ci-r7-3). The names come from go (-list), not from a grep of the file: the test files hold Go source of synthetic
# modules in raw strings, with func Test lines of their own.
#
# Knobs, all optional: CTRLZ_HELPERS (the helpers to run, default "plan shardrun"), CTRLZ_TEST_RUN (a go test -run expression; the
# count of pass lines is then not owed), CTRLZ_TEST_TIMEOUT (default 35m: the plan tests take about five minutes and the shardrun
# ones about eight on an idle machine, side by side here), CTRLZ_TEST_V (print the whole log).
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)

fail() { printf 'helpers: %s\n' "$*" >&2; exit 1; }

# ---- inputs ----------------------------------------------------------------------------------------------------------------
# The paths the job reads, from changed paths on stdin: the two programs and their tests (everything under their directories), this
# script, go.mod and go.sum (the version of the parser and the compiler the scratch module takes), shared/go.mod (run holds its go line
# to the one of go.mod, so a lane that changes only that line changes what the job decides, CJ2-r2-3), and the workflow that runs it.
# The tests build synthetic modules of their own and read nothing else of the tree.
helpers_inputs() {
  awk '
    $0 == "" { next }
    /^\.github\/ci\/(plan|shardrun)\// { print; next }
    /^\.github\/ci\/helpers\.sh$/ { print; next }
    /^(go\.mod|go\.sum)$/ { print; next }
    /^shared\/go\.mod$/ { print; next }
    /^\.github\/workflows\/ci\.yml$/ { print; next }'
}

# ---- plan ------------------------------------------------------------------------------------------------------------------
# The tests belong to the overlay, so a lane that carries the overlay of main's snapshot carries nothing new for them to judge, and
# main's run holds their verdict. A lane that carries another overlay (a changed planner, shard judge, script or workflow) is not
# judged by any run if it skips them: main's snapshot still holds the old files (CIJ2-R1-1). So a lane runs the job when a path the job
# reads differs from the snapshot of main on GitHub (an anonymous fetch of the public main, depth 1, compared with git diff
# --no-renames, as web.sh and distro.sh plan do), and anything it cannot decide runs the job. main, ci/full-<label> (asked before a
# branch lands) and a run by hand always run it.
#
# helpers=0 is a word written in the plan job, which runs the tree's tests before this script (the planner's go test -list), so it is
# not believed anywhere it matters: summary.sh excuses a skipped helpers job on a lane branch only (CIJ2-S1). A tree that wrote helpers=0
# itself on main or ci/full-* gets a red summary, not a green run.
helpers_plan() {
  out="${GITHUB_OUTPUT:-/dev/null}"
  decide() { echo "helpers=$1" >>"$out"; echo "helpers plan: helpers=$1: $2"; }
  case "${GITHUB_EVENT_NAME:-}" in
    workflow_dispatch) decide 1 "a run started by hand"; return 0 ;;
  esac
  case "${GITHUB_REF_NAME:-}" in
    main) decide 1 "main"; return 0 ;;
    ci/full-*) decide 1 "$GITHUB_REF_NAME is the run asked before a branch lands"; return 0 ;;
    ci/*) ;;
    *) decide 1 "not a lane branch (${GITHUB_REF_NAME:-no branch name})"; return 0 ;;
  esac
  if [ -z "${GITHUB_REPOSITORY:-}" ]; then decide 1 "no repository name, so main cannot be read; running rather than guessing"; return 0; fi
  url="${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY.git"
  if ! git -C "$here" fetch --quiet --depth=1 --no-tags "$url" refs/heads/main 2>/dev/null; then
    decide 1 "main could not be fetched from $url; running rather than guessing"; return 0
  fi
  base=$(git -C "$here" rev-parse --short FETCH_HEAD)
  # core.quotepath=false: git otherwise writes a non-ASCII path in quotes with octal escapes, which no anchor matches (CIJ-R03).
  if ! changed=$(git -C "$here" -c core.quotepath=false diff --no-renames --name-only FETCH_HEAD HEAD); then decide 1 "could not compare with main $base; running rather than guessing"; return 0; fi
  if printf '%s\n' "$changed" | grep -q '^"'; then decide 1 "a changed path has a name that git quotes, so it cannot be matched against the inputs; running rather than guessing"; return 0; fi
  total=$(printf '%s\n' "$changed" | grep -c . || true)
  inputs=$(printf '%s\n' "$changed" | helpers_inputs)
  if [ -z "$inputs" ]; then
    decide 0 "$total path(s) differ from main's snapshot $base and none is read by the helper tests; main's run carries them"
  else
    n=$(printf '%s\n' "$inputs" | grep -c . || true)
    decide 1 "$n of $total path(s) that differ from main's snapshot $base are read by the helper tests, first: $(printf '%s\n' "$inputs" | head -n 1)"
  fi
}

# ---- run -------------------------------------------------------------------------------------------------------------------
helpers_run() {
  overlay="${1:-$here/.github/ci}"
  module="${2:-$here}"
  [ -f "$module/go.mod" ] && [ -f "$module/go.sum" ] || fail "run: $module has no go.mod and go.sum, so the version of gopkg.in/yaml.v3 is not known"
  yaml=$(awk '$1 == "gopkg.in/yaml.v3" { print $2; exit }' "$module/go.mod")
  [ -n "$yaml" ] || fail "run: gopkg.in/yaml.v3 is not in $module/go.mod"
  # The language version of the scratch module is the installed toolchain's own: with GOTOOLCHAIN=local a go line above it is an
  # error. That the installed compiler is the one go.mod pins is checked here, from go.mod as data, and not by running the tree's
  # scripts/go-pin-check.sh: nothing of the tree may run before the tests of the overlay, or a tree could rewrite this script, the
  # test files or the go on the path and have the job pass with no test run (CIJ2-S2). The comparison is that script's own: the go line
  # of go.mod (and of shared/go.mod where it exists) against `go env GOVERSION` under GOTOOLCHAIN=local.
  want=$(awk '$1 == "go" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { print $2; exit }' "$module/go.mod")
  [ -n "$want" ] || fail "run: no go X.Y.Z line in $module/go.mod"
  if [ -f "$module/shared/go.mod" ]; then
    got=$(awk '$1 == "go" && $2 ~ /^[0-9]+\.[0-9]+\.[0-9]+$/ { print $2; exit }' "$module/shared/go.mod")
    [ "$got" = "$want" ] || fail "run: $module/shared/go.mod says go ${got:-none}, go.mod says $want"
  fi
  have=$(GOTOOLCHAIN=local go env GOVERSION)
  [ "$have" = "go$want" ] || fail "run: the installed compiler is ${have:-unknown}, go.mod pins go$want (install it; do not rely on a toolchain download)"
  gover="$want"
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  printf 'module ctrlz.test/cihelpers\n\ngo %s\n\nrequire gopkg.in/yaml.v3 %s\n' "$gover" "$yaml" > "$tmp/go.mod"
  cp "$module/go.sum" "$tmp/go.sum"
  for d in ${CTRLZ_HELPERS:-plan shardrun}; do
    [ -f "$overlay/$d/main.go" ] && [ -f "$overlay/$d/main_test.go" ] || fail "run: $overlay/$d has no main.go and main_test.go"
    mkdir "$tmp/$d"
    cp "$overlay/$d/main.go" "$tmp/$d/main.go"
    cp "$overlay/$d/main_test.go" "$tmp/$d/main_test.go"
  done
  cd "$tmp"
  export GOFLAGS=-mod=readonly GOTOOLCHAIN=local
  # The one download, held to go.sum. go.sum is the Panel's, so a version that go.mod names and go.sum does not is an error here.
  GOPROXY="${CTRLZ_HELPERS_GOPROXY:-https://proxy.golang.org}" go mod download gopkg.in/yaml.v3
  export GOPROXY=off
  go vet ./...
  log="$tmp/test.log"
  go test -count=1 -v -timeout "${CTRLZ_TEST_TIMEOUT:-35m}" ${CTRLZ_TEST_RUN:+-run "$CTRLZ_TEST_RUN"} ./... >"$log" 2>&1 \
    || { grep -E "^(--- FAIL|FAIL|panic)" "$log" | head -30; tail -40 "$log"; fail "run: the helper tests failed"; }
  [ -z "${CTRLZ_TEST_V:-}" ] || cat "$log"
  # A selection by CTRLZ_TEST_RUN runs fewer tests on purpose, so the count is only owed to a full run.
  if [ -z "${CTRLZ_TEST_RUN:-}" ]; then
    total=0
    for d in ${CTRLZ_HELPERS:-plan shardrun}; do
      # The listing is read by an assignment of its own and must hold a test: inside the list of a for, set -e does not stop on a
      # go that fails, the loop runs zero times and nothing is checked (CI review round 12, ci-r12-5).
      listing=$(go test -list '.*' "./$d") || fail "run: go test -list failed for $d"
      names=$(printf '%s\n' "$listing" | grep '^Test' || true)
      [ -n "$names" ] || fail "run: go test -list found no test in $d"
      for t in $names; do
        total=$((total + 1))
        grep -q "^--- PASS: $t " "$log" || fail "run: $d/$t did not run and pass (renamed, skipped or deleted?)"
      done
    done
    [ "$total" -gt 0 ] || fail "run: no test function was found in the copied test files"
    echo "helpers: ok, $total helper tests ran and passed, each with its own PASS line (the [no tests to run] note go test may show for shardrun is its child test run, not a summary)"
    printf '%s\n' "helpers: $total tests of plan and shardrun ran and passed, each with its own pass line" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"
  fi
}

case "${1:-}" in
  plan) helpers_plan ;;
  inputs) helpers_inputs ;;
  run) shift; helpers_run "$@" ;;
  *) fail "usage: helpers.sh plan|inputs|run [overlay [module]]" ;;
esac

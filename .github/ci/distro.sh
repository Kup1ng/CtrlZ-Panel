#!/bin/sh
# The job "distro" (P7 A4, Plan.md T-367, spec p7-admin-ops 13.8): the real scripts/client/ctrlz-linux.sh on a real
# distribution, in a systemd container, against a lab of two DoT/DoH nodes and a plain server that must stay silent. One cell of
# the matrix of ci.yml per row of internal/clientdistro/distros.json; the image of a cell is pinned there by tag and digest.
#
#   plan    (plan job, called by plan.sh) distro=1 or distro=0, and distro_install=1, 0, absent or lost, on $GITHUB_OUTPUT: does this
#           run carry the job "distro" (the six cells of the client script) and the job "distro-install" (the two install cells)
#   absent  exit 0 when the word distro_install=absent is true for this checkout and ref, 1 when it is not (summary.sh asks it again)
#   missing exit 0 when this checkout holds no TestInstallCheckOnADistribution, 1 when it does; reads no main (summary.sh, on a lane,
#           for the words absent and lost: a lane whose tree has no test is not judged on it, whatever main holds)
#   inputs  reads changed paths on stdin and prints those a job reads (the rule of plan, testable on its own);
#           CTRLZ_DISTRO_KIND=install asks for the inputs of the install cells, anything else for those of the script cells
#   run     one distribution: pull the pinned image, host-setup.sh as root, TestLinuxScriptOnADistribution with its switch on
#   install one Ubuntu release that is not the panel host: pull the pinned image, build the static host tool, run
#           TestInstallCheckOnADistribution with its switch on (the job "distro-install", LABIMG-r2-1)
#
# Why a job of its own. The test starts a privileged container with systemd as process 1 and installs packages from the
# distribution's mirrors in it, which takes tens of minutes for each distribution, and the test shards skip it by design
# (shardrun: CTRLZ_DISTRO_TEST is not 1). Here the switch is on, and shardrun is not used, so this script judges the result
# itself: a pass line must exist for the test, and a skip of the test itself (the by-design skip of a shard) fails the job.
# A subtest may still skip for its own reason (dnscrypt-proxy older than 2.1 has no DoH); the test prints why.
#
# The install cells (T-365, p6-ops 11.6: "install --check on real 22.04 and 26.04 images, refused with no change on disk"). Another
# test of the same package, TestInstallCheckOnADistribution, runs the two programs a panel owner starts first (ctrlz-host install
# --check and scripts/install/server.sh panel install) in a container of an Ubuntu release that is not 24.04, and shows that both
# refuse and that the disk of the container is the same afterwards. It needs no systemd, no privilege and no network, so it takes
# minutes and not the hour of the script cells, and it runs on two rows only: it fails by design on any other (the test names its
# own two ids), and the job here names only those two.
# It is a job of its own and not a row of the matrix of "distro", for three reasons. The two have different fates in one tree: the
# test lands with its lane, and a tree that does not hold it has nothing for these cells to run, while the script cells always
# have. A cell that ran nothing and ended green would read as a pass of the check it names; a job skipped by its "if" cannot
# (GitHub shows it as skipped and summary.sh says why), and only a job-level "if" can skip a whole matrix, so plan looks for the
# test in the checkout and says absent when it is not there. And each cell keeps one verdict: a second step on the row of 22.04
# would give that cell two tests and a name that says one, and ubuntu-26.04 is no row of distros.json at all (the script has no
# result to give on it), so it needs a cell of its own either way.
#
# The images. The digest in the matrix is the index digest that Docker Hub served on the day the row was written (the date is
# in the comment of ci.yml); `docker pull name:tag@sha256:...` fetches by the digest and ignores the tag, and up.sh starts the
# container with --pull never, so what runs is those bytes and no tag that moved since. images.sh (before and after, as in
# every job that starts a container) proves that nothing else was pulled: it reads the digests of the matrix as pins.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)

fail() { printf 'distro: %s\n' "$*" >&2; exit 1; }


# ---- inputs ----------------------------------------------------------------------------------------------------------------
# The paths that the job reads. The test builds the packages that `go list -test -deps ./internal/clientdistro/` names (the
# lab uses hubpki and deploy today), runs scripts/client/ctrlz-linux.sh and scripts/client/distro/*, and is run by this script
# and judged by the matrix of ci.yml. CTRLZ_DISTRO_DIRS names a file with the repository-relative directories of those
# packages, one per line, which plan makes; a path under one of them is an input, so a package that the test starts to import
# is covered without a line here. Anything under go.mod or go.sum is an input too (a dependency of the lab), as are shared/go.mod, shared/go.sum and scripts/go-pin-check.sh. Everything else is
# not. A path of a directory that is listed counts with all that is below it: an embedded file in a subfolder is read too.
#
# The install cells read other things than the script cells: no client script, but scripts/install/ (server.sh is copied into the
# container) and cmd/ctrlz-host (the host tool is compiled by the job and run in the container). The packages that tool builds
# come from a second go list that plan makes for it, added to the same file.
distro_inputs() {
  awk -v dirsfile="${CTRLZ_DISTRO_DIRS:-}" -v kind="${CTRLZ_DISTRO_KIND:-script}" '
    BEGIN { if (dirsfile != "") while ((getline d < dirsfile) > 0) if (d != "") dir[d] = 1 }
    $0 == "" { next }
    /^internal\/clientdistro\// { print; next }
    kind != "install" && /^scripts\/client\// { print; next }
    kind == "install" && /^(scripts\/install|cmd\/ctrlz-host)\// { print; next }
    /^(go\.mod|go\.sum)$/ { print; next }
    # shared/ is a module of its own that go.mod replaces to (a change of its go.mod or go.sum changes what the lab builds), and
    # run starts with the compiler pin check.
    /^shared\/go\.(mod|sum)$/ { print; next }
    /^scripts\/go-pin-check\.sh$/ { print; next }
    # The job and what judges its images are the overlay: this script, images.sh and the workflow.
    /^\.github\/ci\/(distro|images)\.sh$/ { print; next }
    /^\.github\/workflows\/ci\.yml$/ { print; next }
    { for (d in dir) if (index($0, d "/") == 1) { print; next } }'
}

# ---- plan ------------------------------------------------------------------------------------------------------------------
# Which runs carry the jobs. Six cells of up to an hour each, on a runner that has nothing to do with the verdict of most lanes:
#   - main, ci/full-<label> and a run started by hand: always (a branch is about to land, or someone asked);
#   - a lane branch ci/<label>: only when a path the job reads differs from the snapshot of main on GitHub (an anonymous fetch of
#     the public main, depth 1, compared with git diff --no-renames, as web.sh plan does). A lane that touches none of them gets
#     distro=0 and the summary says that main's run carries the verdict for that tree;
#   - anything this cannot decide (main cannot be fetched, no repository name, go cannot list the packages) runs the job: a
#     runner hour is cheaper than a gap in the verdict.
# The install cells follow the same rule with their own inputs (distro_install=1 or 0), and add two more words for a tree that holds no
# func TestInstallCheckOnADistribution (install_absent_honest says which one, in $absent_state):
#   - absent: the snapshot of main on GitHub does not hold the test either, so there is nothing to lose (the test lands with its lane);
#     on main as much as on a lane, whatever the rule says;
#   - lost: the snapshot of main holds the test and this tree does not, on a lane branch (ci/*, not ci/full-*, not started by hand). Such
#     a tree is either a lane that was cut before the test landed and never touched the package (the snapshot has no history, so
#     ancestry cannot tell), or one that deleted, renamed or moved the test, and the two cannot be told apart from here. A lane is not
#     judged on it: it would be red on an unrelated change until it merged main, which is not what a lane run is for. The word is no
#     pass either (the cells are skipped and summary.sh says so with a warning), and main and ci/full-<label> keep the word 1, so the
#     cells run and fail there, before anything lands without the test (CJ2-r2-1).
#   - lost also stands for a lane whose read of main failed (the fetch's three tries, or a git error: absent_state unknown): the
#     summary excuses a lane without the test whatever main holds, so a github.com outage must not turn a healthy lane red in the plan
#     when the summary would not (CJ2-r3-2). main, ci/full-<label>, a run by hand and a branch that is no lane keep the word 1.
# Any other tree without the test (a run that cannot read main and is no lane, ci/full-*, a run by hand, a branch that is no lane) gets 1 and its cells
# fail. The words are absent and lost and not 0 so that the summary can say "not in this tree" and not "main carries it"; neither word
# lets a job read as a pass.
# The match is loose on purpose (CJ2-r4-s-1, CJ3-r1-s-SEC-1): go and gofmt accept a comment or more than one space between `func` and the
# name and between the name and the opening parenthesis (`func /* c */ TestX(`, which gofmt leaves as it is), and a declaration that this
# grep missed would read as no test at all, so the word absent would switch the install check off in every run with the run green. So
# the pattern is not a declaration: any whole-word mention of the name in the package's _test.go files counts, a comment included.
# A false "present" only makes the cells run, and judge_test fails them without a real
# '--- PASS: TestInstallCheckOnADistribution' line, so the looser match cannot make a green that checked nothing; a miss could. A
# whole word is one that no identifier character touches on either side, so TestInstallCheckOnADistributionX and
# XTestInstallCheckOnADistribution are still other names.
# Both places that look for the test (this tree, and the snapshot of main in install_absent_honest) use the same pattern.
install_test_present() {
  # -s: a tree with no *_test.go file in the package leaves the glob unexpanded, which grep reports as an error; that is "absent".
  grep -Eqs -- '(^|[^[:alnum:]_])TestInstallCheckOnADistribution([^[:alnum:]_]|$)' "$here"/internal/clientdistro/*_test.go
}

# A lane branch in the sense of the plan: ci/<label> that is not ci/full-<label>, and not a run somebody asked for by hand. These are
# the only runs that are ever given a 0, and the only ones that may skip the install cells for a tree without the test.
is_lane() {
  [ "${GITHUB_EVENT_NAME:-}" != workflow_dispatch ] || return 1
  case "${GITHUB_REF_NAME:-}" in
    ci/full-*) return 1 ;;
    ci/*) return 0 ;;
  esac
  return 1
}

# The anonymous read of the snapshot of main, three tries: a transient 5xx of github.com is the usual failure, and a verdict must not
# hang on one (pull_pinned does the same for a pull). The pause is CTRLZ_FETCH_PAUSE seconds, 5 by default.
fetch_main() {
  murl="${GITHUB_SERVER_URL:-https://github.com}/$GITHUB_REPOSITORY.git"
  n=1
  until git -C "$here" fetch --quiet --depth=1 --no-tags "$murl" refs/heads/main 2>/dev/null; do
    [ "$n" -lt 3 ] || return 1
    sleep "${CTRLZ_FETCH_PAUSE:-5}"
    n=$((n + 1))
  done
}

# Is the word "absent" an honest one for this checkout and this ref? Exit 0 when it is, 1 when it is not; $absent_why says why either
# way, and $absent_state which of present (the tree holds the test), main (main itself), neither (neither holds it), lost (main holds
# it and the tree does not) or unknown (main could not be read or searched). "No test in the tree" is not enough, because a lane that
# deletes or renames the test has no test in its tree either, and the install check would switch itself off with the run green
# (CIJ2-R1-2, CIJ2-S3). Absent is true only while the snapshot of main on GitHub does not hold the test either, which is the one state
# the word is for: the test lands with its lane. The state lost is the other half of that, and plan turns it into the word lost on a
# lane (above); anywhere else it stays a reason for the cells to run and fail.
# On main there is nothing to compare with (the fetch of main would be the tree itself), so absent stands there; that stops being right
# the day the test has landed, and then the word is removed from the overlay (README of ci/github, "The install check") and plan says
# 1 or 0 only, rather than this becoming an error that a branch which has no test yet would trip over.
# summary.sh asks this phase again, in the summary job, whose checkout no code of the tree has run in: the word of the plan job is
# written by a job that has run the tree's tests, so a tree could write it itself (CIJ2-S1).
install_absent_honest() {
  absent_why=""
  absent_state=""
  if install_test_present; then absent_state=present; absent_why="the tree holds TestInstallCheckOnADistribution, so there is something to run"; return 1; fi
  case "${GITHUB_REF_NAME:-}" in
    main) absent_state=main; absent_why="main itself, which has no earlier snapshot to compare with"; return 0 ;;
  esac
  absent_state=unknown
  if [ -z "${GITHUB_REPOSITORY:-}" ]; then absent_why="no repository name, so main cannot be read to see whether it holds the test"; return 1; fi
  if ! fetch_main; then
    absent_why="main could not be fetched from $murl (three tries) to see whether it holds the test"; return 1
  fi
  # git grep: 0 a match, 1 none, anything else an error, which is no answer. The glob pathspec keeps it to the package's own directory,
  # as the glob of install_test_present does.
  rc=0
  git -C "$here" grep -qE -- '(^|[^[:alnum:]_])TestInstallCheckOnADistribution([^[:alnum:]_]|$)' FETCH_HEAD -- ':(glob)internal/clientdistro/*_test.go' >/dev/null 2>&1 || rc=$?
  case "$rc" in
    0) absent_state=lost; absent_why="the snapshot of main holds TestInstallCheckOnADistribution and this tree does not: the test was deleted, renamed or moved, or this branch was cut before the test landed (merge main)"; return 1 ;;
    1) absent_state=neither; absent_why="neither this tree nor the snapshot of main holds the test"; return 0 ;;
    *) absent_why="git could not search the snapshot of main for the test"; return 1 ;;
  esac
}

distro_plan() {
  out="${GITHUB_OUTPUT:-/dev/null}"
  # decide <distro 0|1> <reason> [<distro_install 0|1> <reason>]: without the last two the install cells follow the script cells'
  # decision (the run is carried: they run when their test is there).
  decide() {
    echo "distro=$1" >>"$out"; echo "distro plan: distro=$1: $2"
    inst="${3:-1}"
    why="${4:-$2}"
    if ! install_test_present; then
      if install_absent_honest; then
        inst=absent
        why="TestInstallCheckOnADistribution is not in internal/clientdistro of this tree ($absent_why), so the install cells have nothing to run and are skipped; that is no pass of the install check"
        echo "::notice title=distro install check::$why"
      elif [ "$absent_state" = lost ] && is_lane; then
        # A lane that predates the test or lost it: not judged here, said loudly, and judged by ci/full-<label> and main.
        inst=lost
        why="TestInstallCheckOnADistribution is not in internal/clientdistro of this tree and the snapshot of main holds it ($absent_why): this lane is not judged on the install check and its cells are skipped, which is no pass; merge main, or ask for ci/full-<label>, which runs the cells and fails without the test"
        echo "::warning title=distro install check not judged::$why"
      elif [ "$absent_state" = unknown ] && is_lane; then
        # Main could not be read (an outage of github.com after three tries, or no repository name). The summary excuses a lane
        # without the test whatever main holds (it never reads main for the word lost), so the plan must not be stricter than the
        # verdict it feeds: 1 here would turn a healthy lane red for an outage that is not the lane's (CJ2-r3-2). The word is no
        # pass: the warning says that nothing was checked and why, and main and ci/full-<label> run the cells and fail without the test.
        inst=lost
        why="TestInstallCheckOnADistribution is not in internal/clientdistro of this tree and main could not be read to see whether it holds it ($absent_why): this lane is not judged on the install check and its cells are skipped, which is no pass; run again, or ask for ci/full-<label>, which runs the cells and fails without the test"
        echo "::warning title=distro install check not judged::$why"
      else
        # Not absent, and no lane to excuse: the cells run and the cell fails, so a lost test is red and not a quiet skip.
        inst=1
        why="TestInstallCheckOnADistribution is not in internal/clientdistro of this tree and absent would not be true ($absent_why): the install cells run, and fail"
      fi
    fi
    echo "distro_install=$inst" >>"$out"; echo "distro plan: distro_install=$inst: $why"
  }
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
  # The repository is public and the checkout keeps no credential, so this is an anonymous read of the main snapshot.
  if ! git -C "$here" fetch --quiet --depth=1 --no-tags "$url" refs/heads/main 2>/dev/null; then
    decide 1 "main could not be fetched from $url; running rather than guessing"; return 0
  fi
  base=$(git -C "$here" rev-parse --short FETCH_HEAD)
  # core.quotepath=false: git otherwise writes a non-ASCII path in quotes with octal escapes, which no anchor of distro_inputs
  # matches, and the lane would get distro=0 for a change to the client script (CIJ-R03).
  if ! changed=$(git -C "$here" -c core.quotepath=false diff --no-renames --name-only FETCH_HEAD HEAD); then decide 1 "could not compare with main $base"; return 0; fi
  # A path git still quotes (a newline or another control character in the name) cannot be matched: run rather than guess.
  if printf '%s\n' "$changed" | grep -q '^"'; then decide 1 "a changed path has a name that git quotes, so it cannot be matched against the inputs; running rather than guessing"; return 0; fi
  # The packages the test builds, test files included, as directories of this checkout. A directory outside it (the module
  # cache) is a dependency whose version go.mod and go.sum name.
  dirs="${RUNNER_TEMP:-${TMPDIR:-/tmp}}/ctrlz-distro-dirs"
  if ! listed=$(cd "$here" && go list -test -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' ./internal/clientdistro/ 2>/dev/null); then
    decide 1 "go could not list the packages the distribution test builds; running rather than guessing"; return 0
  fi
  printf '%s\n' "$listed" | awk -v root="$here/" 'index($0, root) == 1 { print substr($0, length(root) + 1) }' | sort -u > "$dirs"
  if ! grep -qx 'internal/clientdistro' "$dirs"; then
    decide 1 "the package list of the distribution test has no internal/clientdistro in this checkout; running rather than guessing"; return 0
  fi
  total=$(printf '%s\n' "$changed" | grep -c . || true)
  # The install cells: the same list plus what the host tool builds, so a change to a package of the tool is an input. Only worth
  # asking when the test is there; with no test the word is absent whatever this says.
  instflag=1
  instwhy="the install cells run: nothing here said otherwise"
  if install_test_present; then
    idirs="$dirs.install"
    if hostlist=$(cd "$here" && go list -deps -f '{{if not .Standard}}{{.Dir}}{{end}}' ./cmd/ctrlz-host 2>/dev/null); then
      { cat "$dirs"; printf '%s\n' "$hostlist" | awk -v root="$here/" 'index($0, root) == 1 { print substr($0, length(root) + 1) }'; } | sort -u > "$idirs"
      iinputs=$(printf '%s\n' "$changed" | CTRLZ_DISTRO_KIND=install CTRLZ_DISTRO_DIRS="$idirs" distro_inputs)
      if [ -z "$iinputs" ]; then
        instflag=0
        instwhy="$total path(s) differ from main's snapshot $base and none is read by the install check; main's run carries the install verdict for this tree"
      else
        instwhy="$(printf '%s\n' "$iinputs" | grep -c . || true) of $total path(s) that differ from main's snapshot $base are read by the install check, first: $(printf '%s\n' "$iinputs" | head -n 1)"
      fi
    else
      instwhy="go could not list the packages of the host tool; running rather than guessing"
    fi
  fi
  inputs=$(printf '%s\n' "$changed" | CTRLZ_DISTRO_DIRS="$dirs" distro_inputs)
  if [ -z "$inputs" ]; then
    decide 0 "$total path(s) differ from main's snapshot $base and none is read by the distribution test; main's run carries the distribution verdict for this tree" "$instflag" "$instwhy"
  else
    n=$(printf '%s\n' "$inputs" | grep -c . || true)
    decide 1 "$n of $total path(s) that differ from main's snapshot $base are read by the distribution test, first: $(printf '%s\n' "$inputs" | head -n 1)" "$instflag" "$instwhy"
  fi
}

# ---- run and install --------------------------------------------------------------------------------------------------------
# The id and the image of the cell, which the workflow hands over from the matrix it spells out.
cell_check() {
  id="${CTRLZ_DISTRO_ID:-}"
  image="${CTRLZ_DISTRO_IMAGE:-}"
  case "$id" in '' | *[!a-z0-9.-]*) fail "$1: CTRLZ_DISTRO_ID is not a distribution id of distros.json" ;; esac
  # The same shape as checkImage of the test and up.sh: a tag AND an index digest, so the pull is by digest.
  printf '%s\n' "$image" | grep -Eq '^[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$' \
    || fail "$1: CTRLZ_DISTRO_IMAGE is not an image pinned by tag and sha256 digest"
}

# A pull can fail for a reason that is not the image: a Docker Hub rate limit (429) or a reset connection. Three tries, 30 seconds
# apart, and the log says so; a pull that fails three times is the failure it looks like (CIJ-R06).
pull_pinned() {
  tries=3
  n=1
  until docker pull "$image"; do
    [ "$n" -lt "$tries" ] || fail "$1: docker pull of $image failed $tries times"
    echo "distro: docker pull of $image failed (try $n of $tries; a Docker Hub rate limit or a reset connection is the usual cause); trying again in 30 s" >&2
    sleep 30
    n=$((n + 1))
  done
  # up.sh and the install test start the container with --pull never or only when the image is missing, so the image must be found
  # by this very reference.
  have=$(docker image inspect --format '{{.Id}}' "$image") || fail "$1: docker does not find $image after the pull, and the test never pulls"
  [ -n "$have" ] || fail "$1: docker reports no image id for $image"
}

# Runs go test for one test of the package with its switch on, keeps the log in $log, and fails unless the test passed itself: a
# green that ran nothing is worse than a red (-run that names no test, or the by-design skip of a shard, both exit 0).
# $1 phase, $2 test name, $3 go test timeout. The status of go test goes to a file because the pipe to tee hides it, and it is
# read in an if: under set -e the pipe's subshell would end at a failing go test before it could write the status.
judge_test() {
  log=$(mktemp)
  rc=$(mktemp)
  trap 'rm -f "$log" "$rc"' EXIT
  { if go test -count=1 -timeout "$3" -v -run "^$2\$" ./internal/clientdistro/ 2>&1; then echo 0 > "$rc"; else echo "$?" > "$rc"; fi; } | tee "$log"
  [ "$(cat "$rc")" = 0 ] || fail "$1: go test ended with status $(cat "$rc") on $id"
  # The hint (CJ4-r1-c-R4-4): install_test_present is a loose match, so a comment or a string in internal/clientdistro/*_test.go that
  # only names the test starts the cells on a tree that has no such func, and this is the line that then fails. Say so, or the
  # reader looks for a flake in a run whose cause is a word in a comment. Only the install phase has that cause: the script cells are
  # never gated by install_test_present, so sending their reader there would name a cause that cannot apply (CJ4-r2-c-F2).
  hint=""
  if [ "$1" = install ]; then
    hint=" (if no func $2 is declared in internal/clientdistro of this tree, a comment or a string that only names it was taken for the test by install_test_present: declare the test or take the word out)"
  fi
  grep -q -- "^--- PASS: $2 " "$log" || fail "$1: no pass line for $2 on $id; the test did not run to a verdict$hint"
  if grep -q -- "^--- SKIP: $2 " "$log"; then fail "$1: $2 skipped on $id with its switch on"; fi
}

distro_run() {
  cell_check run
  cd "$here"
  # Nothing of the tree runs before the pull (CJ4-r2-s-CJ5-s-3). setup-go puts directories the runner user can write to at the front
  # of PATH, and a script of the tree could leave an executable named docker there; the pull the Panel lint allows
  # (pullAllowed, imageuse_test.go) is only as good as the command that runs it, so cell_check, docker and the pull come first
  # and go-pin-check.sh, host-setup.sh and the test come after. Tree code can still call docker later in the job; that is no new
  # power (the runner holds no secret), and the entry claims only what the order gives it: the argument is checked, and the command
  # is the runner's docker.
  docker version >/dev/null
  pull_pinned run
  sh scripts/go-pin-check.sh
  # The lab addresses on the loopback device and the low ports for the unprivileged user that runs the test.
  sudo -n sh scripts/client/distro/host-setup.sh

  export CTRLZ_DISTRO_TEST=1 CTRLZ_DISTRO_ID="$id" CTRLZ_DISTRO_IMAGE="$image"
  # -timeout 60m: the test refuses less than 40 minutes left at its start and names 60 as the figure it needs (scenario_test.go,
  # minDistroBudget times 3/2); the job's own bound is above it. -v so that a pass line, and the reason of any subtest that
  # skips, are in the log.
  judge_test run TestLinuxScriptOnADistribution 60m
  summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
  printf '%s\n' "distro $id: passed on $image" >> "$summary"
  echo "distro: ok ($id)"
}

# One install cell. No host-setup.sh and no sudo: the container has no systemd, no privilege and no network (the test starts it
# with --network none), so nothing of the lab's addresses is needed. The host tool is built here for the container: a static
# binary, because the image's libc is older than the runner's, and the test hashes it itself and hands the hash to server.sh.
distro_install() {
  cell_check install
  cd "$here"
  # The plan said this tree holds the test; a script that is run without it must not say pass for a check that is not there.
  install_test_present || fail "install: TestInstallCheckOnADistribution is not in internal/clientdistro of this tree, so there is nothing to run (plan says absent only while the snapshot of main does not hold it either; a tree that lost the test, or a run that could not read main, ends here)"
  # The pull before any script of the tree, as in distro_run (CJ4-r2-s-CJ5-s-3).
  docker version >/dev/null
  pull_pinned install
  sh scripts/go-pin-check.sh
  bin=$(mktemp -d)
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o "$bin/ctrlz-host" ./cmd/ctrlz-host
  [ -s "$bin/ctrlz-host" ] || fail "install: go build wrote no host tool"

  export CTRLZ_DISTRO_TEST=1 CTRLZ_DISTRO_ID="$id" CTRLZ_DISTRO_IMAGE="$image" CTRLZ_HOST_BIN="$bin/ctrlz-host"
  # The test's own contexts add up to well under this (a container start of up to ten minutes, a few disk snapshots of five); the
  # bound of the job is above it for the pull and the compile.
  judge_test install TestInstallCheckOnADistribution 30m
  summary="${GITHUB_STEP_SUMMARY:-/dev/null}"
  printf '%s\n' "distro install $id: both programs refused with no change on disk, on $image" >> "$summary"
  echo "distro: install ok ($id)"
}

case "${1:-}" in
  plan) distro_plan ;;
  inputs) distro_inputs ;;
  run) distro_run ;;
  install) distro_install ;;
  absent) if install_absent_honest; then echo "distro: absent is true: $absent_why"; else echo "distro: absent is not true: $absent_why"; exit 1; fi ;;
  missing) if install_test_present; then echo "distro: the tree holds TestInstallCheckOnADistribution"; exit 1; else echo "distro: the tree holds no TestInstallCheckOnADistribution"; fi ;;
  *) fail "usage: distro.sh plan|inputs|run|install|absent|missing" ;;
esac

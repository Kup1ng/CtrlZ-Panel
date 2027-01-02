#!/bin/sh
# The job of vmlab.yml (P6 O15, Plan.md T-356 to T-358, T-362, T-363, T-365, T-366, T-373; spec p6-ops 11.5 and 11.6): four
# KVM machines on a network with no route out, the steps of 11.6, and the judge of the logs (internal/vmlab TestVMLab). One
# phase per step of the workflow, so that each step has one exact run line:
#
#   probe   does the runner have /dev/kvm? Writes kvm=yes or kvm=no to $GITHUB_OUTPUT; the lab's steps run only on yes, the sweep
#           always. A runner without KVM ends the job green, with the reason in the job summary: TCG would be too slow for the soak.
#   tools   jq on the runner, and `scripts/vmlab/lab-release.sh tools` (the lab builds of ctrlz-host and ctrlz-release, and the
#           release set of scripts/release-set.sh)
#   inputs  the Node repository at NODE_REF and `scripts/vmlab/lab-inputs.sh build` (every download and build of the lab release's
#           inputs); VMLAB_IMAGE_URL and RELEASE_OS_MANIFEST_SHA256 come from the step's env, named in the workflow
#   run     scripts/vmlab/vmlab.sh run WORD as root (the scenario: see vmlab_scenario): the image is fetched from VMLAB_IMAGE_URL and held to VMLAB_IMAGE_SHA256 (both
#           from the step's env, named in the workflow), the lab runs for VMLAB_SOAK_MINUTES, the logs end in the log directory
#   judge   stops the lab's machines, then CTRLZ_VMLAB=1 go test -run TestVMLab over those logs; a skip or a missing pass line fails the step
#   sweep   stops the lab's machines again, then: no value of the credential list of the run may be in a file that is about to be published,
#           and on a run with the real dashboards no file and no line of their build
#
# Three phases that only answer, for vmlab.yml's job word and for labweb.sh:
#
#   word    does this run carry the real dashboards? Writes real=0 or real=1 to $GITHUB_OUTPUT (the job web-images runs on 1)
#   real    the same answer, 0 or 1 and nothing else, on stdout
#   need    "<scenario> <MiB>": the memory labweb.sh asks of this runner before it asks for the scenario's images (0: none)
#
# The real dashboards (p6-ops 11.6, rows T-362, T-363 and T-373). For base and standard the job web-images builds the two images and
# labweb.sh brings them here; inputs then asks lab-inputs.sh for VMLAB_WEB=real. Their pages and stylesheets, which carry compiled
# HeroUI Pro code, stay in $work/private: the judge reads them there and no step uploads that directory.
#
# The directories. Logs go to $GITHUB_WORKSPACE/vmlab-logs, because the upload step names a path inside the workspace and no
# expression (check-tree.mjs holds the upload to exactly that). Everything with a credential in it (the disks, the keys, the
# seeds, the list of the run's credential values) stays in $RUNNER_TEMP/vmlab-work, which no step uploads.
#
# What stops the inputs phase. lab-inputs.sh ends with status 70, naming it, while a download has no announcement day
# (tools/release/announced.tsv, sources.yaml) or no pin; nothing of it is fetched before that.
#
# The scenario. One run is one scenario from empty disks (p6-ops 11.6.1), and the branch the run was started on names it:
# ci/vmlab-<word>-<label> runs <word>, every other ref runs base. So the workflow stays one job with one artifact, two scenarios run
# side by side from two branches, and no value a person types at the start of a run reaches a script.
set -eu
here=$(cd "$(dirname "$0")/../.." && pwd)
out="${GITHUB_WORKSPACE:-$here}/vmlab-logs"
tmp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
work="$tmp/vmlab-work"
rel="$tmp/vmlab-release"
list="$work/secrets.list"
# What labweb.sh leaves for this script: the slices of the web build that the logs are searched for, and the mark of a scenario whose
# real images were not asked for because its lab will not run here.
needles="$tmp/vmlab-web.needles"
not_run_mark="$tmp/vmlab-web.not-run"
# The memory the lab's machines of the scenario standard need with the host's own share (MiB): machines_need of internal/vmlab, which
# its test TestStandardNeedIsTheOneTheVMLabJobAsks holds to this line. Stated once.
STANDARD_NEED_MIB=13824

fail() { printf 'vmlab: %s\n' "$*" >&2; exit 1; }
# The words with a step file and a judge in scripts/vmlab and internal/vmlab. A branch that asks for another is refused before the
# lab is built, not run as base. kitback and the three kitnight words have
# their step files only on the throwaway branches of the night kits (Plan.md D217, D224).
vmlab_scenario() {
  case "${GITHUB_REF_NAME:-}" in
    ci/vmlab-*-*) word=${GITHUB_REF_NAME#ci/vmlab-}; word=${word%%-*} ;;
    ci/vmlab-*) fail "the branch ${GITHUB_REF_NAME} names no scenario: ci/vmlab-<word>-<label>" ;;
    *) word=base ;;
  esac
  case "$word" in
    base | standard | faults | failover | failback | secrecy | adopt | nodesfirst | upgrade | osupgrade | firstcat | blockpage | kitback | kitnight | kitnightbad | kitnightback) printf '%s\n' "$word" ;;
    *) fail "there is no lab scenario of the word the branch ${GITHUB_REF_NAME} names (base, standard, faults, failover, failback, secrecy, adopt, nodesfirst, upgrade, osupgrade, firstcat, blockpage, kitback, kitnight, kitnightbad, kitnightback)" ;;
  esac
}
note() { printf '%s\n' "$*" >> "${GITHUB_STEP_SUMMARY:-/dev/null}"; }

# The one rule for "real": the scenario is one whose row asks for the real dashboards, and the tree's lab-inputs.sh knows the
# hand-over. A branch from before it spends no HeroUI download and runs as it did, with the placeholder.
vmlab_real() {
  s=$(vmlab_scenario) || exit 1
  r=0
  case $s in
    base | standard)
      st=0
      grep -q VMLAB_WEB_TAG "$here/scripts/vmlab/lab-inputs.sh" || st=$?
      # 1 is a tree from before the hand-over. Anything above it is a file that cannot be read, which says neither.
      case $st in 0) r=1 ;; 1) ;; *) fail "scripts/vmlab/lab-inputs.sh cannot be read, so nobody can say which images this run carries" ;; esac
      ;;
  esac
  echo "$r"
}
vmlab_word() {
  r=$(vmlab_real) || exit 1
  echo "real=$r"
  echo "real=$r" >> "${GITHUB_OUTPUT:-/dev/null}"
}
vmlab_need() {
  s=$(vmlab_scenario) || exit 1
  m=0
  [ "$s" != standard ] || m=$STANDARD_NEED_MIB
  echo "$s $m"
}

vmlab_probe() {
  cd "$here"
  v=$(bash scripts/vmlab/vmlab.sh probe) || fail "probe: scripts/vmlab/vmlab.sh probe failed"
  case "$v" in
    kvm=yes | kvm=no) ;;
    *) fail "probe: scripts/vmlab/vmlab.sh probe printed neither kvm=yes nor kvm=no" ;;
  esac
  echo "$v"
  echo "$v" >> "${GITHUB_OUTPUT:-/dev/null}"
  if [ "$v" = kvm=no ]; then
    note "### vmlab: not run"
    note ""
    note "This runner has no usable /dev/kvm, so the lab did not run (the TCG fallback is too slow for the soak). The script stays for the owner's servers (O18). Nothing was done and the job is green."
  fi
}

vmlab_tools() {
  cd "$here"
  scenario=$(vmlab_scenario) || exit 1
  echo "vmlab: scenario $scenario"
  note "### vmlab: scenario $scenario"
  # vmlab.sh installs its own host tools (qemu, cloud-localds, nft, jq ...) from the runner's Ubuntu archive; jq is asked for here
  # as well because the heartbeat and the API calls of the steps use it, and a missing one should stop before the lab starts.
  if ! command -v jq >/dev/null 2>&1; then
    sudo -n apt-get update -qq
    sudo -n apt-get install -y -qq --no-install-recommends jq
  fi
  jq --version
  sh scripts/go-pin-check.sh
  bash scripts/vmlab/lab-release.sh tools --out "$rel"
}

# The commit of the public Node repository that the lab is built against: its packaging and its binaries go into the lab release. No
# credential is used, and what was fetched is compared with the pin.
NODE_REF=bb289fd197b5a10836c33f06f74a3d110033625c

vmlab_inputs() {
  cd "$here"
  [ -n "${VMLAB_IMAGE_URL:-}" ] && [ -n "${RELEASE_OS_MANIFEST_SHA256:-}" ] || fail "inputs: VMLAB_IMAGE_URL and RELEASE_OS_MANIFEST_SHA256 come from the env of the step"
  case $NODE_REF in *[!0-9a-f]*) fail "inputs: NODE_REF is not a commit" ;; esac
  [ ${#NODE_REF} = 40 ] || fail "inputs: NODE_REF is not a commit"
  # Outside the checkout, so that it is in no Docker build context.
  node="$tmp/node-repo"
  rm -rf "$node"
  git init -q "$node"
  git -C "$node" fetch -q --depth 1 https://github.com/Kup1ng/CtrlZ-Node.git "$NODE_REF"
  git -C "$node" checkout -q --detach FETCH_HEAD
  [ "$(git -C "$node" rev-parse HEAD)" = "$NODE_REF" ] || fail "inputs: the Node checkout is not at $NODE_REF"
  # The SDKs the runner image brings are not used by this job, and the lab wants the room: two releases' images and the disks of
  # four machines. Only on a GitHub runner, which is thrown away.
  if [ "${GITHUB_ACTIONS:-}" = true ]; then
    sudo -n rm -rf /usr/share/dotnet /usr/local/lib/android /opt/ghc
    df -h /
  fi
  # The first fetch of a file input that is announced and not pinned yet prints its size and hash, for a reviewed edit of
  # tools/release/sources.yaml; the build after it still refuses the unpinned file. With every input pinned this does nothing.
  # The two real dashboards are on this machine's Docker when labweb.sh fetch loaded them; without a hand-over lab-inputs.sh
  # builds its placeholder. Nothing the runner's environment holds may choose.
  unset VMLAB_WEB VMLAB_WEB_TAG
  r=$(vmlab_real) || exit 1
  if [ "$r" = 1 ] && [ ! -e "$not_run_mark" ]; then
    export VMLAB_WEB=real VMLAB_WEB_TAG=lab
  fi
  bash scripts/vmlab/lab-inputs.sh pins --out "$rel" || fail "inputs: lab-inputs.sh pins ended with status $? (70 names a missing announcement)"
  bash scripts/vmlab/lab-inputs.sh build --out "$rel" --node-repo "$node" || fail "inputs: lab-inputs.sh build ended with status $? (70 names a missing announcement or pin)"
}

vmlab_run() {
  cd "$here"
  [ -n "${VMLAB_IMAGE_URL:-}" ] && [ -n "${VMLAB_IMAGE_SHA256:-}" ] || fail "run: VMLAB_IMAGE_URL and VMLAB_IMAGE_SHA256 come from the env of the step"
  scenario=$(vmlab_scenario) || exit 1
  mkdir -p "$work" "$out"
  set +e
  sudo -n env "VMLAB_RELEASE_DIR=$rel" "VMLAB_OUT=$out" "VMLAB_WORK=$work" "VMLAB_SOAK_MINUTES=60" \
    "VMLAB_IMAGE_URL=$VMLAB_IMAGE_URL" "VMLAB_IMAGE_SHA256=$VMLAB_IMAGE_SHA256" bash scripts/vmlab/vmlab.sh run "$scenario"
  rc=$?
  set -e
  # vmlab.sh ran as root: the judge (the runner's user) must read the logs and the list of values, and the upload must read the logs.
  sudo -n chown -R "$(id -u):$(id -g)" "$out"
  [ ! -e "$list" ] || sudo -n chown "$(id -u):$(id -g)" "$list"
  # The pages of the dashboards, which only the judge reads.
  [ ! -e "$work/private" ] || sudo -n chown -R "$(id -u):$(id -g)" "$work/private"
  [ "$rc" = 0 ] || fail "run: scripts/vmlab/vmlab.sh run $scenario ended with status $rc (status 70 names a missing input of lab-release.sh)"
}

vmlab_judge() {
  cd "$here"
  scenario=$(vmlab_scenario) || exit 1
  vmlab_stop_machines || fail "judge: a lab machine was still running and could not be stopped, so the logs are not final"
  log=$(mktemp)
  rcf=$(mktemp)
  trap 'rm -f "$log" "$rcf"' EXIT
  # The judge reads text files only; 20 minutes is far above what it needs, and below the bound of the job.
  # The status of go test goes to a file because the pipe to tee hides it; it is read in an if, since under set -e the subshell of
  # the pipe would end at a failing go test before it could write the status.
  { if CTRLZ_VMLAB=1 CTRLZ_VMLAB_SCENARIO="$scenario" CTRLZ_VMLAB_LOGS="$out" CTRLZ_VMLAB_SECRETS="$list" CTRLZ_VMLAB_PRIVATE="$work/private" go test -count=1 -timeout 20m -v -run '^TestVMLab$' ./internal/vmlab/ 2>&1; then echo 0 > "$rcf"; else echo "$?" > "$rcf"; fi; } | tee "$log"
  [ "$(cat "$rcf")" = 0 ] || fail "judge: go test ended with status $(cat "$rcf")"
  # A green that judged nothing is worse than a red: a skip, or a -run that matches no test, exits 0.
  grep -q -- '^--- PASS: TestVMLab ' "$log" || fail "judge: no pass line for TestVMLab, so nothing was judged"
  if grep -q -- '^--- SKIP: TestVMLab ' "$log"; then fail "judge: TestVMLab skipped with CTRLZ_VMLAB=1"; fi
  # A scenario whose machine does not fit on this runner starts none and passes as a run that did not happen. The summary must say so:
  # a green job here is no proof of the row the scenario serves.
  if grep -q 'vmlab: NOT RUN: ' "$log"; then
    why=$(sed -n 's/.*vmlab: NOT RUN: //p' "$log" | head -n 1 | tr -cd 'A-Za-z0-9 ,.()-' | cut -c1-300)
    note "### vmlab: $scenario NOT RUN"
    note ""
    note "No machine was started and nothing is proven: $why"
    echo "::warning title=vmlab::$scenario NOT RUN: $why"
    return 0
  fi
  note "vmlab: the scenario $scenario ran to its end and TestVMLab passed over $(find "$out" -type f | wc -l | tr -d ' ') log file(s)"
}

# The lab's machines and the writers that go with them. vmlab.sh starts every machine as root (qemu, -daemonize, -pidfile
# $work/<role>.pid, -serial file:<log directory>/console-<role>.log) and follows the kernel log into outside/drop.log, and stops them
# itself on a normal end. After a cancelled or timed-out run step it may not have: a root qemu then still appends to its console log,
# and the log directory can change between the sweep and the upload, or between the judge and the sweep (CIJ residual S2). So both
# steps stop them before they read a file, and fail when one cannot be stopped.
#
# Which processes. Only the lab's own, found two ways that need no list of roles: the pid files of the work directory, where the
# number is trusted only while the process that has it is a lab qemu (a pid file outlives its machine and the number may be another
# process's by now), and an exact match of the command line, which is what qemu-system-x86_64 -name lab-<role> looks like after
# -daemonize and catches a machine whose pid file was never written. The brackets in the patterns keep the sudo and pgrep processes
# that carry them in their own arguments from matching themselves (and, for pkill, from killing the sudo above it). A power cut
# (SIGKILL) is what vmlab.sh's own vm_kill does too.
LAB_QEMU='^[q]emu-system-x86_64 -name lab-'
LAB_FOLLOWER='[j]ournalctl -k -f -o short-unix'
# The two other root writers of the log directory (CIJ2-S4). The orchestrator is `bash scripts/vmlab/vmlab.sh run WORD` as the step starts it
# through sudo (a subshell it forks keeps that command line): after a cancel it may be alive, appending step logs to the directory and
# able to start a machine again with vm_start after the machines were stopped. And the capture pipeline is `journalctl | grep
# --line-buffered VMLAB-OUT >> outside/drop.log` (the scenario secrecy has a second one, VMLAB-LAN, of the traffic inside the lab): killing journalctl does not wait for the grep, so a last line can still arrive while the
# sweep reads the directory. The anchored brackets keep these patterns from matching the pkill and sudo that carry them.
LAB_ORCHESTRATOR='^[b]ash scripts/vmlab/vmlab\.sh run( [a-z][a-z0-9]*)?$'
LAB_CAPTURE='^[g]rep --line-buffered VMLAB-(OUT|LAN)$'

# One pid per line: the live lab qemu processes.
vmlab_machines() {
  for f in "$work"/*.pid; do
    [ -f "$f" ] || continue
    pid=$(sudo -n cat "$f" 2>/dev/null || true)
    case "$pid" in '' | *[!0-9]*) continue ;; esac
    args=$(ps -o args= -p "$pid" 2>/dev/null || true)
    case "$args" in "qemu-system-x86_64 -name lab-"*) echo "$pid" ;; esac
  done
  pgrep -f "$LAB_QEMU" 2>/dev/null || true
}

# Is any other writer of the log directory still alive: the follower, the capture pipe's grep, the orchestrator.
vmlab_writers_alive() {
  for pat in "$LAB_FOLLOWER" "$LAB_CAPTURE" "$LAB_ORCHESTRATOR"; do
    if pgrep -f "$pat" >/dev/null 2>&1; then return 0; fi
  done
  return 1
}

# One round of kills: the orchestrator first, so that nothing starts a machine or opens a log again behind the sweep of the machines
# below, then every machine found, then the follower and the capture grep. A pid that an earlier round already named is not announced
# again.
vmlab_kill_round() {
  sudo -n pkill -9 -f "$LAB_ORCHESTRATOR" 2>/dev/null || true
  pids=$(vmlab_machines | sort -u)
  for pid in $pids; do
    case " $announced " in *" $pid "*) ;; *) echo "vmlab: stopping the lab machine with pid $pid"; announced="$announced $pid" ;; esac
    sudo -n kill -9 "$pid" 2>/dev/null || true
  done
  sudo -n pkill -f "$LAB_FOLLOWER" 2>/dev/null || true
  sudo -n pkill -f "$LAB_CAPTURE" 2>/dev/null || true
}

# The kill is repeated on every try of the wait and not asked once (CJ2-r2-2). A cancelled step can leave a root `qemu ... -daemonize`
# in the middle of its fork, or a child of the probe loop forked between the pgrep and the kill, and such a process appears after the
# list of the first round was made: waiting alone would never end it and the step would fail with "could not be stopped" for a lab
# that a second kill removes. Only a process that survives every round fails the step.
vmlab_stop_machines() {
  announced=""
  n=0
  while :; do
    vmlab_kill_round
    # SIGKILL is asked, not yet done: the process is gone when neither a pid file nor the match finds a machine, and the other writers
    # are not in the list of processes. Ten seconds is far more than a kernel needs to reap them.
    if [ -z "$(vmlab_machines)" ] && ! vmlab_writers_alive; then return 0; fi
    n=$((n + 1))
    [ "$n" -le 10 ] || return 1
    sleep 1
  done
}

# Defence in depth: vmlab.sh keeps credentials out of the log directory and TestVMLab proves it, but a failed or skipped judge
# must not turn into a publication of a value the run knew. Any value of the list found in the logs (binary files read as text
# too), a file that is named like the list, or a symlink (upload-artifact follows one, grep -r does not) empties the directory
# before the upload, and fails the step.
#
# This step runs after a cancelled or timed-out run too, when vmlab_run never reached its chown: the logs and the list are then
# still root's (infra.sh makes the list 0600), and a sweep that could not read them would call them clean. So it takes them over
# first, and a file it cannot read, or a grep that ended in error, is a failure, never a clean pass (CIJ-R01).
vmlab_sweep() {
  # First of all: no machine may be left that can write into what is read below and uploaded after it.
  stopped=0
  vmlab_stop_machines || stopped=1
  [ -d "$out" ] || { [ "$stopped" = 0 ] || fail "sweep: a lab machine could not be stopped"; echo "vmlab: no log directory, nothing to sweep"; return 0; }
  bad=0
  why=""
  if [ "$stopped" = 1 ]; then bad=1; why="a lab machine could not be stopped, so the logs may still change"; fi
  me="$(id -u):$(id -g)"
  sudo -n chown -R "$me" "$out" || { bad=1; why="the log directory could not be taken over"; }
  if [ -e "$list" ]; then
    sudo -n chown "$me" "$list" || { bad=1; why="the credential list could not be taken over"; }
    # -r is not "exists": a list the sweep cannot read is a list it cannot check the logs against.
    if [ ! -r "$list" ]; then bad=1; why="the credential list cannot be read"; fi
  fi
  if [ "$bad" = 0 ] && [ -s "$list" ]; then
    pats=$(mktemp)
    trap 'rm -f "$pats"' EXIT
    st=0
    grep -v '^[[:space:]]*$' "$list" > "$pats" || st=$?
    # grep ends 1 when no line was selected (a list of blank lines): nothing to look for. 2 or more is an error.
    if [ "$st" -gt 1 ]; then bad=1; why="the credential list could not be read"; fi
    if [ "$bad" = 0 ] && [ -s "$pats" ]; then
      st=0
      grep -rqaF -f "$pats" "$out" || st=$?
      # 0: a value is in a log. 1: none. Anything else (an unreadable file) says nothing about the logs, so it is not a pass.
      if [ "$st" != 1 ]; then bad=1; why="a credential value was in the logs, or the logs could not be read"; fi
    fi
  fi
  if [ -n "$(find "$out" -iname 'secrets*' -print -quit)" ]; then bad=1; why="a file named like the credential list was in the logs"; fi
  if [ -n "$(find "$out" -type l -print -quit)" ]; then bad=1; why="a symlink was in the logs"; fi
  # The real dashboards are compiled HeroUI Pro code, and the log artifact of a public repository is public. A file of the build is
  # refused by its name; a line of it that a crashed server or a message quoted is found by the slices labweb.sh fetch cut from the
  # images. Only on a run that carries them: a tree without the hand-over writes the placeholder's own pages into its logs, and
  # emptying those would leave such a run without evidence. When this script cannot tell, it says that the run did.
  # The slices are there only when the images were loaded, whatever the tree's files say by now.
  r=$(vmlab_real) || r=1
  [ ! -e "$needles" ] || r=1
  if [ "$r" = 1 ] && [ -n "$(find "$out" -type f \( -iname '*.html' -o -iname '*.css' -o -iname '*.js' -o -iname '*.woff2' -o -iname '*.map' \) -print -quit)" ]; then bad=1; why="a file of the web build was in the logs"; fi
  if [ "$bad" = 0 ] && [ "$r" = 1 ] && [ ! -e "$not_run_mark" ]; then
    if [ ! -s "$needles" ]; then
      bad=1
      why="there are no slices of the web build to search the logs for"
    else
      st=0
      grep -rqaF -f "$needles" "$out" || st=$?
      if [ "$st" != 1 ]; then bad=1; why="code of the web build was in the logs, or the logs could not be read"; fi
    fi
  fi
  if [ "$bad" = 1 ]; then
    # Under sudo: a file that is still root's cannot be removed by the runner's user.
    sudo -n find "$out" -mindepth 1 -delete || echo "vmlab: the log directory could not be emptied" >&2
    fail "sweep: $why; the log directory was emptied and nothing is uploaded"
  fi
  # An empty list is right for a run that started no machine; for any other the judge refuses it. Here it must not read as a search.
  if [ ! -s "$list" ]; then echo "vmlab: the run's credential list is empty or missing, so no credential was searched for"; return 0; fi
  echo "vmlab: the logs hold no value of the run's credential list"
}

case "${1:-}" in
  probe) vmlab_probe ;;
  tools) vmlab_tools ;;
  inputs) vmlab_inputs ;;
  run) vmlab_run ;;
  judge) vmlab_judge ;;
  sweep) vmlab_sweep ;;
  word) vmlab_word ;;
  real) vmlab_real ;;
  need) vmlab_need ;;
  *) fail "usage: vmlab.sh probe|tools|inputs|run|judge|sweep|word|real|need" ;;
esac

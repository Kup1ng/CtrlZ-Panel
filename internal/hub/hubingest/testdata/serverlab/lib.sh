# shellcheck shell=bash
# A stand-in for the library of the server test kit, for serverlab_test.go: the same names lab.sh uses, a panel that exists only as
# files in $FAKE, and no host of anybody's. It holds the order of what lab.sh does and what it refuses; what the real commands answer
# on the real panel only the server run shows.
#
# What the test sets: FAKE (the folder), FAKE_CLOCK, FAKE_SLOW (the nodes answer slowly once the test runs), FAKE_OUTPUT (what the
# test binary prints), FAKE_SHA (the hash of the sent binary).

LOGDIR="$SRV_LOGDIR"; STATE="$SRV_STATE"; REMOTE_DIR=/srv/fake
mkdir -p "$LOGDIR" "$STATE"
alias_of() { case "$1" in panel|n1|n2) echo "fake-$1" ;; *) return 1 ;; esac; }
dns_ip() { case "$1" in n1) echo 192.0.2.1 ;; n2) echo 192.0.2.2 ;; *) return 1 ;; esac; }
zone_detect() { ZONE=zone.invalid; }
ZONE=""
SSH_BIN=fake_ssh
SCP_BIN=true

GATE=""; GATE_MIN=1; CHECKS=0; FAILS=0; VERDICT_DONE=0; LOGFILE=""; RB=(); RB_VERIFY=""; RO=0
say() { printf '%s\n' "$*"; [ -n "$LOGFILE" ] && printf '%s\n' "$*" >>"$LOGFILE"; return 0; }
note() { say "  # $*"; }
gate_begin() { GATE=$1; GATE_MIN=$2; LOGFILE="$LOGDIR/${GATE,,}.log"; CHECKS=0; FAILS=0; VERDICT_DONE=0; trap '_on_exit' EXIT; say "== $GATE begin"; }
chk() { local label=$1; shift; CHECKS=$((CHECKS + 1)); if "$@"; then say "  ok   $label"; else say "  BAD  $label"; FAILS=$((FAILS + 1)); fi; return 0; }
rb_add() { local s; s=$(printf '%q ' "$@"); RB+=("$s"); }
_on_exit() {
  local rc=$? i
  trap - EXIT
  for ((i = ${#RB[@]} - 1; i >= 0; i--)); do eval "${RB[$i]}" >/dev/null 2>&1 || say "ROLLBACK_STEP_FAILED"; done
  if [ -n "$RB_VERIFY" ] && ! "$RB_VERIFY" >/dev/null 2>&1; then say "${GATE}_FAIL:STATE_NOT_BACK"; VERDICT_DONE=1; rc=1; fi
  if [ "$VERDICT_DONE" = 0 ]; then say "${GATE}_FAIL:NO_VERDICT"; rc=1; fi
  exit "$rc"
}
verdict() {
  VERDICT_DONE=1
  if [ "$CHECKS" -lt "$GATE_MIN" ]; then say "${GATE}_FAIL:TOO_FEW_CHECKS"; return 1; fi
  if [ "$FAILS" -gt 0 ]; then say "${GATE}_FAIL:CHECKS"; return 1; fi
  say "${GATE}_OK"
}
fail_now() { say "${GATE}_FAIL:$1"; VERDICT_DONE=1; exit 1; }
finish() { verdict; exit $?; }
eq() { [ "$1" = "$2" ]; }
ge() { [ "$1" -ge "$2" ] 2>/dev/null; }
gt() { [ "$1" -gt "$2" ] 2>/dev/null; }
re() { printf '%s' "$1" | grep -q -E -- "$2"; }
num() { printf '%s' "$1" | grep -q -E '^[0-9]+$'; }
kv() { printf '%s\n' "$1" | tr ' ' '\n' | sed -n "s/^$2=//p" | head -1; }
sha_of() { sha256sum "$1" | cut -d' ' -f1; }
redact_file() { [ -f "$1" ] || return 0; mv "$1" "$2"; }

running() { [ -e "$FAKE/running" ]; }
count_of() { if [ -e "$FAKE/$1" ]; then echo 1; else echo 0; fi; }

# rx: the panel and the nodes. Every command is written to $FAKE/calls; the answers follow from the files of $FAKE.
rx() {
  local h=$1 i; shift
  local c="$*"
  printf '%s %s\n' "$h" "$c" >>"$FAKE/calls"
  case "$c" in
    # The Docker picture is one command made of several of the ones below, so it is matched first.
    *'echo images='*) echo "images=5 volumes=aaaaaaaaaaaa networks=bbbbbbbbbbbb containers=11 lab=0" ;;
    *'$(u "$GX")'*) echo "0.5 6000 1.0 1.0 40 0.5 0.5 0.1 0.1 0.1 0.1 0.1 0.1 5000000 104857600 9000000 209715200" ;;
    *'/proc/stat'*) i=$(cat "$FAKE/ticks" 2>/dev/null || echo 0); echo $((i + 1)) >"$FAKE/ticks"; echo "1.0 1.0 1.0 $((1000 + i * 100)) $((900 + i * 100)) 0 0.5" ;;
    *'current_clocksource'*) echo "${FAKE_CLOCK:-kvm-clock}" ;;
    *'ps --format'*) echo 0 ;;
    *'ps -q | wc -l'*) echo 11 ;;
    *'ps -q | tr'*) echo "c1 c2 c3 c4 c5 c6 c7 c8 c9 c10 c11 " ;;
    *'{{.State.Status}}'*) for i in 1 2 3 4 5 6 7 8 9 10 11; do echo "/live-$i|running|healthy|0|false"; done ;;
    *'{{.Name}} {{.Id}}'*) printf '%s system.slice/%s.scope\n' ctrlz-hub-1 h ctrlz-worker-1 w ctrlz-clickhouse-1 c ctrlz-postgres-1 g ;;
    *'docker image inspect'*) echo sha256:0000 ;;
    *'docker network create'*) touch "$FAKE/net" ;;
    *'docker network rm'*) rm -f "$FAKE/net" ;;
    *'docker network ls'*) count_of net ;;
    *'docker rm -fv'*) rm -f "$FAKE/running" ;;
    *'docker ps -a --filter'*'--format'*) echo ;;
    *'docker ps -aq --filter'*) if running; then echo abc123; fi ;;
    *'docker ps -a --filter'*) if running; then echo 1; else echo 0; fi ;;
    *'docker ps -q --no-trunc'*) if running; then echo abc123; fi ;;
    *'docker update'*) case "$c" in *'--cpus 1 '*) echo 1 >"$FAKE/cpus" ;; *'--cpus 2 '*) echo 2 >"$FAKE/cpus" ;; esac ;;
    *'HostConfig.Memory'*) echo "2281701376 $(cat "$FAKE/cpus")000000000" ;;
    *'NetworkSettings.Networks'*) echo "ctrlz-ch-test-net " ;;
    *'docker inspect --format'*'cpu.weight'*) for i in 1 2 3 4 5 6 7 8 9 10 11; do echo 100; done ;;
    *'echo ${d#/sys/fs/cgroup/}'*) echo system.slice/docker-abc123.scope ;;
    *'/docker-abc123.scope/cpu.weight'*) echo 9 ;;
    *'$g/cpu.weight'*) echo 10 ;;
    *'$g/cpu.max'*) echo "200000 100000" ;;
    *'ip -4 route show'*) echo 0 ;;
    *'list ruleset | wc -l'*) echo 120 ;;
    *'list ruleset | sha256sum'*) printf '%064d\n' 7 ;;
    *'mkdir -p'*) touch "$FAKE/work" ;;
    *'rm -rf'*) rm -f "$FAKE/work" ;;
    *'test -e'*) if [ -e "$FAKE/work" ]; then echo y; else echo n; fi ;;
    *'sha256sum '*'hubingest.test'*) echo "$FAKE_SHA" ;;
    *'pgrep -x hubingest.test | wc -l'*) if running; then echo 1; else echo 0; fi ;;
    *'pkill'*) rm -f "$FAKE/running" ;;
    *'touch '*'/go'*) touch "$FAKE/gate" ;;
    *'/var/lib/ctrlz/serving'*) if [ "$h" = n1 ]; then echo 1; else echo 0; fi ;;
    *'dig +tcp'*) i=5; if [ -n "${FAKE_SLOW:-}" ] && running; then i=2500; fi
      printf 'ns1.zone.invalid. 60 IN A 192.0.2.9\n;; Query time: %s msec\n' "$i" ;;
    *'/proc/loadavg'*) echo 0.5 ;;
    *MemAvailable*) echo 6000 ;;
    *'df -BG'*) echo 40 ;;
    nproc) echo 4 ;;
    *) echo "fake panel: no answer for: $c" >>"$FAKE/unknown" ;;
  esac
}

# fake_ssh: the one call that lab.sh makes itself, the test run. It is the test binary on the panel: it waits for the gate the way
# chlab_test.go does, prints what a passing run prints and takes its container with it.
fake_ssh() {
  local i
  printf '%s\n' "${@: -1}" >"$FAKE/start"
  printf 'panel START\n' >>"$FAKE/calls"
  touch "$FAKE/running"
  for ((i = 0; i < 600; i++)); do
    [ -e "$FAKE/gate" ] && break
    running || return 1
    sleep 0.05
  done
  if [ -n "${FAKE_SLOW:-}" ]; then
    for ((i = 0; i < 600; i++)); do running || return 1; sleep 0.05; done
  fi
  cat "$FAKE_OUTPUT"
  rm -f "$FAKE/running"
}

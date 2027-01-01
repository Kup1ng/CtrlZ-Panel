#!/usr/bin/env bash
# Helpers of the lab script: addresses, ssh, state, secrets, the step runner, TOTP and the admin API. Sourced by vmlab.sh.
# shellcheck disable=SC2034

# ---- the lab network ---------------------------------------------------------------------------------------------------
# One IPv4 and one IPv6 network, both private to the lab. The host holds the .1 / ::1 address as the machines' gateway, and
# net.sh drops and logs everything that is not for the lab itself, so the gateway is the "outside link" of 11.5.
LAB4_NET=10.77.0.0/24
LAB6_NET=fd77:7a62:1::/64
GW4=10.77.0.1
GW6=fd77:7a62:1::1
# The sources of the L13 case (SC 8a.11) are aliases of the client in a public-class range: a claim link refuses a private
# source (netclass.IsPublic), so a resolver in LAB4_NET can never be linked. Only the lab's bridge ever carries them.
L13_NET=11.77.0.0/24
BRIDGE=vmlab0
# The nodes of the run and whether each has a FREE_IP: the two lines a scenario's step file may set (p6-ops 11.6.1). They are
# assigned here, without a default from the environment, so nothing outside the scenario decides what machines it has.
SC_NODES="node1 node2"
SC_FREE=0
# A run with no node (SC_NODES="") has the panel alone, and its step file also says which memory profile the panel is installed
# with and how large its machine must be: lab_roles takes what the host can give between the two numbers.
SC_PROFILE=
SC_PANEL_MIN_MIB=0
SC_PANEL_MAX_MIB=0
# SC_SKIP_SMALL=1: a host too small for the machine ends the run with the word NOT RUN (infra.sh, not_run) and not as a failure.
SC_SKIP_SMALL=0
# The machine the two canaries are sent from (steps.sh): the client, and the panel in a run that has none.
CANARY_ROLE=client
ROLES="panel node1 node2 client"
declare -gA IP4=([panel]=10.77.0.10 [node1]=10.77.0.11 [node2]=10.77.0.12 [node3]=10.77.0.13 [client]=10.77.0.20)
declare -gA IP6=([panel]=fd77:7a62:1::10 [node1]=fd77:7a62:1::11 [node2]=fd77:7a62:1::12 [node3]=fd77:7a62:1::13 [client]=fd77:7a62:1::20)
declare -gA MAC=([panel]=52:54:00:77:00:10 [node1]=52:54:00:77:00:11 [node2]=52:54:00:77:00:12 [node3]=52:54:00:77:00:13 [client]=52:54:00:77:00:20)
declare -gA MEM=([panel]=8192 [node1]=1536 [node2]=1536 [node3]=1536 [client]=1024)
# The memory profile that the panel is installed with (p7-panel-convert 16); lab_roles takes the smallest for three nodes.
PANEL_PROFILE=small
declare -gA CPUS=([panel]=2 [node1]=1 [node2]=1 [node3]=1 [client]=1)
declare -gA DISK=([panel]=60G [node1]=12G [node2]=12G [node3]=12G [client]=8G)
# The node's own service addresses (DNS_IP and PROXY_IP, p4-nodes 4.2, and FREE_IP, SC 5.2b, when the scenario has one). They
# are extra addresses on the node's interface.
declare -gA DNS_IP=([node1]=10.77.0.111 [node2]=10.77.0.112 [node3]=10.77.0.113)
declare -gA PROXY_IP=([node1]=10.77.0.211 [node2]=10.77.0.212 [node3]=10.77.0.213)
declare -gA FREE_IP=([node1]=10.77.0.221 [node2]=10.77.0.222 [node3]=10.77.0.223)
ZONE=dns.lab.test
PANEL_HOST=panel.lab.test
ADMIN_HOST=admin.lab.test
# The claim link host the install derives from PANEL_HOST (D82): verify. and the panel host without its "panel" label. It is written out,
# and not derived here, so the lab says on its own what the install must have produced.
CLAIM_HOST=verify.lab.test
ADMIN_USER=labadmin
# The probe name: the nodes answer ns1.<zone> by its form alone (shared contract 8a.11 L13), so no tenant is needed. Its A is
# the DNS_IP of the node in slot 1, which is the first node enrolled.
PROBE_NAME=ns1.$ZONE
SUDO=${VMLAB_SUDO-sudo}

# ---- logging, state, secrets -------------------------------------------------------------------------------------------
log() { printf '%s vmlab: %s\n' "$(date -u +%H:%M:%S)" "$*" >&2; }
fail() { log "ERROR: $*"; return 1; }
now() { date +%s; }

mkdir -p "$WORK/state"
state_set() { printf '%s\n' "$2" >"$WORK/state/$1"; }
state_get() { cat "$WORK/state/$1" 2>/dev/null || true; }

# secret_add records a value the judge must never find in $OUT. Only the work directory holds the list.
secret_add() { [ -n "$1" ] && printf '%s\n' "$1" >>"$WORK/secrets.list"; }

# jar_secrets JAR: every cookie of a jar is a secret of the run: a session or refresh token opens the account, and T-392
# searches the machines for it. A login, a reauthentication and a password change each give new values, so `api` reads the
# jar after every request. A value goes to grep as a pattern file, never as an argument.
jar_secrets() {
  local v
  [ -f "$1" ] || return 0
  while IFS= read -r v; do
    grep -qxF -f <(printf '%s\n' "$v") "$WORK/secrets.list" 2>/dev/null || secret_add "$v"
  done < <(awk -F'\t' 'NF >= 7 && length($7) >= 16 { print $7 }' "$1")
}

# jq_secret FILTER VALUE...: jq -n, where each VALUE is one `input` of FILTER, in order. The values go in on standard input
# (printf is a builtin): an --arg is on jq's command line, which any process of the lab's host reads in /proc.
jq_secret() {
  local f=$1
  shift
  printf '%s\n' "$@" | jq -cnR "$f"
}

# out_put writes a file of the log directory, creating its directory.
out_put() { mkdir -p "$(dirname "$OUT/$1")"; cat >"$OUT/$1"; }
out_append() { mkdir -p "$(dirname "$OUT/$1")"; cat >>"$OUT/$1"; }

# out_redact: standard input without the lines that hold a secret value of the run, and with the password of a URL cut out.
# For text the lab did not write itself, such as a container's log. With no list of secrets to read, nothing passes.
out_redact() {
  sed -E 's#(://[^/@:[:space:]]*):[^/@[:space:]]*@#\1:***@#g' | { grep -vF -f "$WORK/secrets.list" || true; }
}

# host_available_mib: MemAvailable of the lab's host in MiB, or nothing when it cannot be read.
host_available_mib() {
  awk '$1 == "MemAvailable:" { print int($2 / 1024) }' "${VMLAB_MEMINFO:-/proc/meminfo}" 2>/dev/null || true
}
# HOST_MIB is the one reading that the start of a run decides from. lab_roles takes it, and the size of a panel-only machine,
# NOT RUN and the memory check of infra.sh all hold that number: MemAvailable moves by itself, so a second reading a MiB lower
# would refuse the machine that the first one sized.
HOST_MIB=

# panel_only_roles: the one machine of a run with no node and no client. Its memory is what the host can give beside its own 1 GiB,
# never over SC_PANEL_MAX_MIB and never under SC_PANEL_MIN_MIB: below that the guest's MemTotal would not reach the edge of its
# profile (the kernel keeps a few hundred MiB of what qemu is given), so the run does not shrink the machine and the memory check
# of infra.sh stops it.
panel_only_roles() {
  local want=$SC_PANEL_MIN_MIB
  ROLES="panel"
  PANEL_PROFILE=$SC_PROFILE
  CANARY_ROLE=panel
  if [ -n "$HOST_MIB" ] && [ "$(( HOST_MIB - 1024 ))" -gt "$want" ]; then want=$(( HOST_MIB - 1024 )); fi
  [ "$want" -le "$SC_PANEL_MAX_MIB" ] || want=$SC_PANEL_MAX_MIB
  MEM[panel]=$want
}

# lab_roles: the machines of this run. The judge of a scenario registers the same node list, so only these exist. With a third
# node the panel is a machine of 6 GiB on the profile mini, as the owner's is: a runner has about 14,200 MiB to give, and
# a panel of 8 GiB beside three nodes, the client and the host's own 1 GiB asks for 14,848.
lab_roles() {
  HOST_MIB=$(host_available_mib)
  case $SC_NODES in
    "node1 node2") ROLES="panel $SC_NODES client" ;;
    "node1 node2 node3") ROLES="panel $SC_NODES client"; MEM[panel]=6144; PANEL_PROFILE=mini ;;
    "") panel_only_roles ;;
    *) fail "SC_NODES of the scenario is '$SC_NODES', not empty, 'node1 node2' or 'node1 node2 node3'" ;;
  esac
}

# ---- the evidence of the further scenarios (p6-ops 11.6.1; internal/vmlab/evidence_test.go reads it) --------------------
# The script writes what it did and what it read; the judge does all the arithmetic. A mark is an act of the script, written
# after the act took effect. A fact is one reading; a reading that failed is the word `unread`, which no clause accepts, so a
# broken session or a dead machine can never read as "nothing happened". Times are the host's clock.
ev_mark() { # CASE RUN MARK
  mkdir -p "$OUT/fault"
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$(date +%s.%N)" >>"$OUT/fault/marks.tsv"
}
# ev_mark_at CASE RUN MARK TIME: a mark of an act whose time a machine recorded itself (the start of a unit in its journal), on
# a machine whose clock offset the case records. No time is no mark: the step fails, and the judge misses the mark.
ev_mark_at() {
  [[ $4 =~ ^[0-9]+(\.[0-9]+)?$ ]] || { log "no time was read for the mark $3 of $1"; return 1; }
  mkdir -p "$OUT/fault"
  printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$4" >>"$OUT/fault/marks.tsv"
}
ev_fact() { # CASE RUN FACT VALUE
  local v=${4-}
  v=${v//[$'\t\r\n']/ }
  [ -n "$v" ] || v=unread
  mkdir -p "$OUT/fault"
  printf '%s\t%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "$v" "$(date +%s.%N)" >>"$OUT/fault/facts.tsv"
}
# clock_measure ROLE: how far a machine's clock is from the host's (machine less host), in seconds, in CLOCK_OFF, or nothing
# when it could not be told. The connection is opened first and only the question is timed: the handshake of ssh is most of a
# second and would be read as a skew. It is timed five times and the shortest round trip is kept: the machine read its clock somewhere
# inside it, so half of it is the most the midpoint can be wrong. Over one second says too little, and is unread.
clock_measure() {
  local line pid from to a b r i n=0 best="" v=""
  coproc EV_PEER { vm "$1" 'echo go; for i in 1 2 3 4 5; do read -r _ || exit 0; date +%s.%N; done'; } 2>/dev/null
  # bash unsets these when the coprocess ends, so a machine that refuses at once must not end the step here.
  pid=${EV_PEER_PID:-} from=${EV_PEER[0]:-} to=${EV_PEER[1]:-}
  if [ -n "$from" ] && read -r -t 20 line <&"$from" 2>/dev/null && [ "$line" = go ]; then
    for i in 1 2 3 4 5; do
      a=$(date +%s.%N)
      echo >&"$to" || break
      read -r -t 5 r <&"$from" || break
      b=$(date +%s.%N)
      [[ $r =~ ^[0-9]+\.[0-9]+$ ]] || break
      n=$i
      read -r best v <<<"$(awk -v a="$a" -v r="$r" -v b="$b" -v best="$best" -v v="$v" 'BEGIN {
        d = b - a
        if (d <= 1 && (best == "" || d < best + 0)) { best = sprintf("%.6f", d); v = sprintf("%.3f", r - (a + b) / 2) }
        print best, v
      }')"
    done
  fi
  # A machine that stopped answering would hold the wait for as long as ssh keeps the connection.
  if [ -n "$pid" ]; then
    [ "$n" = 5 ] || kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  fi
  CLOCK_OFF=$v
}
# ev_offset CASE RUN ROLE: that offset as the fact offset_ROLE. The times of a series are stamped on the machine that asked, and
# a mark may be stamped by a node, so the judge needs it.
ev_offset() {
  clock_measure "$3"
  ev_fact "$1" "$2" "offset_$3" "$CLOCK_OFF"
}
# clock_sync ROLE: the machine's clock is set to the host's. A machine of the lab takes its time at boot from the emulated CMOS
# clock, which counts whole seconds, and one that runs no node has no time source in the lab's network, so it kept an offset of
# up to a second for the whole run, above what the judge accepts between two clocks. The machine steps its own clock by the
# offset, so the time the command travels adds no error.
clock_sync() {
  local i
  for ((i = 0; i < 3; i++)); do
    clock_measure "$1"
    [ -z "$CLOCK_OFF" ] || break
    sleep 5
  done
  [ -n "$CLOCK_OFF" ] || { log "the clock of $1 could not be compared with the host's"; return 1; }
  vms "$1" "$CLOCK_OFF" <<'EOF'
set -e
timedatectl set-ntp false
date -s "@$(date +%s.%N | awk -v off="$1" '{ printf "%.6f", $1 - off }')" >/dev/null
EOF
  log "the clock of $1 was $CLOCK_OFF s from the host's and was set to it"
}

# ---- ssh -------------------------------------------------------------------------------------------------------------
SSH_OPTS=(-i "$WORK/id_lab" -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR
  -o ConnectTimeout=5 -o ServerAliveInterval=15 -o ServerAliveCountMax=8 -o BatchMode=yes)

# vm ROLE CMD...: run a command as the ubuntu user. vms ROLE ARGS...: read a script on stdin and run it as root with ARGS as
# $1 $2 ... (quoted, so nothing is split or expanded on the way).
vm() { local r=$1; shift; ssh "${SSH_OPTS[@]}" "ubuntu@${IP4[$r]}" "$@"; }
vms() {
  local r=$1 a=""; shift
  [ $# -gt 0 ] && a=$(printf '%q ' "$@")
  vm "$r" "sudo -n bash -s -- $a"
}
vm_put() { scp -q "${SSH_OPTS[@]}" "$2" "ubuntu@${IP4[$1]}:$3"; }
vm_get() { scp -q "${SSH_OPTS[@]}" "ubuntu@${IP4[$1]}:$2" "$3"; }

wait_ssh() { # ROLE SECONDS
  local r=$1 t=$2 end=$(( $(now) + $2 ))
  until vm "$r" true 2>/dev/null; do
    [ "$(now)" -lt "$end" ] || { log "$r: no ssh after $t s"; return 1; }
    sleep 3
  done
}

# ---- the step runner ----------------------------------------------------------------------------------------------------
ABORT=0
run_step() { # NAME crit|soft FUNCTION
  local s e
  local name=$1 crit=$2 fn=$3 st=ok
  mkdir -p "$OUT/steps"
  s=$(now)
  if [ "$ABORT" = 1 ]; then
    printf '%s\tskip\t%s\t%s\n' "$name" "$s" "$s" >>"$OUT/steps.tsv"
    log "step $name skipped: an earlier step that the rest needs failed"
    return 0
  fi
  log "step $name"
  # A subshell with errexit, so the first failing command ends the step; the step's output goes to its own log, which the
  # judge reads for secrets and nothing else. The subshell must NOT stand in an `if`, `!`, `&&` or `||`: bash ignores errexit
  # for everything inside such a command, even when the subshell sets -e itself, so a step would run to its end and take the
  # status of its last command (P6O15-r1-1). The caller's own -e is lifted for the one line and put back, so its status can
  # be read.
  local rc=0 had_e=0
  case $- in *e*) had_e=1 ;; esac
  set +e
  ( set -Eeuo pipefail; "$fn" ) >"$OUT/steps/$name.log" 2>&1
  rc=$?
  [ "$had_e" = 1 ] && set -e
  if [ "$rc" != 0 ]; then
    st=fail
    log "step $name FAILED with status $rc (steps/$name.log)"
    [ "$crit" = crit ] && ABORT=1
    # steps.sh says what a failed step leaves behind for its reader.
    if declare -F step_failed >/dev/null; then (step_failed "$name") >>"$OUT/steps/$name.log" 2>&1 || true; fi
  fi
  e=$(now)
  printf '%s\t%s\t%s\t%s\n' "$name" "$st" "$s" "$e" >>"$OUT/steps.tsv"
  return 0
}

# ---- TOTP (RFC 6238, SHA-1, 30 s, 6 digits) ---------------------------------------------------------------------
# The admin's authenticator is the script itself. A code is spent when used (`totp_step_reused`), so totp_code waits for a
# step later than the last one it handed out.
# hmac_sha1 HEXKEY HEXMESSAGE (RFC 2104), with openssl's plain digest alone: openssl takes a MAC key only on its command
# line, where any process of the host reads it. The padded keys are written by the builtin printf into a pipe.
hmac_sha1() {
  local inner i b key=$1 msg=$2 ipad="" opad=""
  while [ ${#key} -lt 128 ]; do key+=00; done # a key of ours is 20 bytes, the block of SHA-1 is 64
  for ((i = 0; i < 128; i += 2)); do
    b=$((16#${key:i:2}))
    printf -v ipad '%s\\x%02x' "$ipad" $((b ^ 0x36))
    printf -v opad '%s\\x%02x' "$opad" $((b ^ 0x5c))
  done
  # The formats are \xNN escapes and nothing else.
  # shellcheck disable=SC2059
  inner=$({ printf "$ipad"; printf '%s' "$msg" | xxd -r -p; } | openssl dgst -sha1 -r | cut -c1-40)
  # shellcheck disable=SC2059
  { printf "$opad"; printf '%s' "$inner" | xxd -r -p; } | openssl dgst -sha1 -r | cut -c1-40
}
totp_code() { # BASE32SECRET
  local sec key ctr step last mac off bin
  sec=$(printf '%s' "$1" | tr -d ' =' | tr 'a-z' 'A-Z')
  while [ $(( ${#sec} % 8 )) -ne 0 ]; do sec="$sec="; done
  key=$(printf '%s' "$sec" | base32 -d | xxd -p -c 256)
  last=$(state_get totp_last); last=${last:-0}
  step=$(( $(date +%s) / 30 ))
  while [ "$step" -le "$last" ]; do sleep 1; step=$(( $(date +%s) / 30 )); done
  state_set totp_last "$step"
  ctr=$(printf '%016x' "$step")
  mac=$(hmac_sha1 "$key" "$ctr")
  off=$(( 0x${mac:39:1} ))
  bin=$(( 0x${mac:$((off * 2)):8} & 0x7fffffff ))
  printf '%06d' $(( bin % 1000000 ))
}

# ---- the admin API -----------------------------------------------------------------------------------------------------
# api METHOD PATH [JSON]: one request to the admin host through its Caddy, with the cookie jar of the lab. The body is read from
# standard input of curl (never an argument), the answer body goes to stdout and its status code to $WORK/api.code, because a
# command substitution would lose a variable. A caller that wants a failure on a non-2xx uses api_ok. A step that acts as a
# customer sets API_HOST and API_JAR for its calls, so the admin's session is left as it was.
API_EXTRA=()
api_send() {
  local code
  local m=$1 p=$2 body=${3-}
  local host=${API_HOST:-$ADMIN_HOST} jar=${API_JAR:-$WORK/jar}
  code=$(printf '%s' "$body" | curl -sS -k --max-time 60 --resolve "$host:443:${IP4[panel]}" \
    -b "$jar" -c "$jar" -X "$m" -H 'Content-Type: application/json' -H "Origin: https://$host" \
    "${API_EXTRA[@]}" --data-binary @- -o "$WORK/api.body" -w '%{http_code}' "https://$host/api/v1$p") || code=000
  printf '%s' "$code" >"$WORK/api.code"
}
# The admin's session ends after 15 idle minutes (session.AdminIdle), and the scenarios wait longer than that without a
# request. So a 401 of the admin's own jar logs in once more and asks again; otherwise every reading after such a wait is
# `unread` and a healthy run is red.
api() {
  api_send "$@"
  if [ "$(cat "$WORK/api.code")" = 401 ] && [ -z "${API_JAR-}" ] && [ "${API_RELOGIN-}" != 1 ] && [[ $2 != /auth/* ]] &&
    [ -n "$(state_get admin_ready)" ]; then
    local API_RELOGIN=1
    log "the admin's session is over: logging in again"
    admin_relogin >/dev/null || log "the admin could not log in again"
    api_send "$@"
  fi
  jar_secrets "${API_JAR:-$WORK/jar}"
  cat "$WORK/api.body"
}
api_ok() { # METHOD PATH [JSON]: fail unless 2xx; log method, path and code only (bodies hold install commands and secrets)
  api "$@"
  local code; code=$(cat "$WORK/api.code")
  log "api $1 $2 -> $code"
  [[ $code =~ ^2 ]] || { log "the answer was not 2xx"; return 1; }
}

# api_stepup TOKEN: the next api calls carry the step-up token. The header comes from a file of the work directory: the
# value of -H is on curl's command line. The caller empties API_EXTRA after the request.
api_stepup() {
  (umask 077; printf 'X-Ctrlz-Step-Up: %s\n' "$1" >"$WORK/stepup.hdr")
  API_EXTRA=(-H "@$WORK/stepup.hdr")
}

# admin_session: first login, forced password change, TOTP enrolment, second login. Idempotent through the state files.
admin_session() {
  if [ -n "$(state_get admin_ready)" ]; then admin_relogin; return; fi
  local otp pw secret code
  otp=$(vms panel <<'EOF'
cat /etc/ctrlz/bootstrap-password
EOF
)
  # The file is one line for a person, `one-time password: ...` (internal/admincli/output.go).
  otp=${otp##*: }
  secret_add "$otp"
  [[ $otp =~ ^[A-Z2-7]{24}$ ]] || { log "the first admin's password file has a shape the lab does not know"; return 1; }
  # No `head` at the end of the pipe: with pipefail a reader that quits early would turn a good password into status 141.
  pw=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')A9z
  secret_add "$pw"
  state_set admin_password "$pw"
  rm -f "$WORK/jar"
  api_ok POST /auth/login "$(jq_secret '{username: input, password: input}' "$ADMIN_USER" "$otp")" >/dev/null
  api_ok POST /me/password "$(jq_secret '{current_password: input, new_password: input}' "$otp" "$pw")" >/dev/null
  secret=$(api_ok POST /me/totp/setup '{}' | jq -r .secret)
  [ -n "$secret" ] && [ "$secret" != null ] || return 1
  secret_add "$secret"
  state_set totp_secret "$secret"
  code=$(totp_code "$secret")
  api_ok POST /me/totp/confirm "$(jq_secret '{code: input}' "$code")" >/dev/null
  state_set admin_ready 1
  admin_relogin
}
admin_relogin() {
  local pw secret code
  pw=$(state_get admin_password); secret=$(state_get totp_secret)
  rm -f "$WORK/jar"
  code=$(totp_code "$secret")
  api_ok POST /auth/login "$(jq_secret '{username: input, password: input, totp_code: input}' "$ADMIN_USER" "$pw" "$code")" >/dev/null
  admin_fresh
}
# admin_fresh opens the two hour window of `admin-fresh` routes. It can be the first request after a long wait, and `api`
# logs in again for no /auth/ path (a code asked before the login is older than the one the login spends), so a request that
# may be repeated goes first.
admin_fresh() {
  [ "${API_RELOGIN-}" = 1 ] || api GET /me >/dev/null
  local code; code=$(totp_code "$(state_get totp_secret)")
  api_ok POST /auth/totp/fresh "$(jq_secret '{code: input}' "$code")" >/dev/null
}
# admin_stepup METHOD PATH: a token for one request that asks every time (D88). Prints the token on stdout, which the caller
# keeps in a variable.
admin_stepup() {
  local code tok
  code=$(totp_code "$(state_get totp_secret)")
  tok=$(api_ok POST /auth/totp/fresh "$(jq_secret '{code: input, for: {method: input, path: input}}' "$code" "$1" "$2")" | jq -r .token)
  [ -z "$tok" ] || [ "$tok" = null ] || secret_add "$tok"
  printf '%s' "$tok"
}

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
ROLES="panel node1 node2 client"
declare -gA IP4=([panel]=10.77.0.10 [node1]=10.77.0.11 [node2]=10.77.0.12 [client]=10.77.0.20)
declare -gA IP6=([panel]=fd77:7a62:1::10 [node1]=fd77:7a62:1::11 [node2]=fd77:7a62:1::12 [client]=fd77:7a62:1::20)
declare -gA MAC=([panel]=52:54:00:77:00:10 [node1]=52:54:00:77:00:11 [node2]=52:54:00:77:00:12 [client]=52:54:00:77:00:20)
declare -gA MEM=([panel]=8192 [node1]=1536 [node2]=1536 [client]=1024)
declare -gA CPUS=([panel]=2 [node1]=1 [node2]=1 [client]=1)
declare -gA DISK=([panel]=60G [node1]=12G [node2]=12G [client]=8G)
# The node's own service addresses (DNS_IP and PROXY_IP, p4-nodes 4.2). They are extra addresses on the node's interface.
declare -gA DNS_IP=([node1]=10.77.0.111 [node2]=10.77.0.112)
declare -gA PROXY_IP=([node1]=10.77.0.211 [node2]=10.77.0.212)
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

# out_put writes a file of the log directory, creating its directory.
out_put() { mkdir -p "$(dirname "$OUT/$1")"; cat >"$OUT/$1"; }
out_append() { mkdir -p "$(dirname "$OUT/$1")"; cat >>"$OUT/$1"; }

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
  fi
  e=$(now)
  printf '%s\t%s\t%s\t%s\n' "$name" "$st" "$s" "$e" >>"$OUT/steps.tsv"
  return 0
}

# ---- TOTP (RFC 6238, SHA-1, 30 s, 6 digits) ---------------------------------------------------------------------
# The admin's authenticator is the script itself. A code is spent when used (`totp_step_reused`), so totp_code waits for a
# step later than the last one it handed out.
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
  mac=$(printf '%s' "$ctr" | xxd -r -p | openssl dgst -sha1 -mac HMAC -macopt "hexkey:$key" -binary | xxd -p -c 64)
  off=$(( 0x${mac:39:1} ))
  bin=$(( 0x${mac:$((off * 2)):8} & 0x7fffffff ))
  printf '%06d' $(( bin % 1000000 ))
}

# ---- the admin API -----------------------------------------------------------------------------------------------------
# api METHOD PATH [JSON]: one request to the admin host through its Caddy, with the cookie jar of the lab. The body is read from
# standard input of curl (never an argument), the answer body goes to stdout and its status code to $API_CODE through a file,
# because a command substitution would lose a variable. A caller that wants a failure on a non-2xx uses api_ok. A step that
# acts as a customer sets API_HOST and API_JAR for its calls, so the admin's session is left as it was.
API_EXTRA=()
api() {
  local code
  local m=$1 p=$2 body=${3-}
  local host=${API_HOST:-$ADMIN_HOST} jar=${API_JAR:-$WORK/jar}
  code=$(printf '%s' "$body" | curl -sS -k --max-time 60 --resolve "$host:443:${IP4[panel]}" \
    -b "$jar" -c "$jar" -X "$m" -H 'Content-Type: application/json' -H "Origin: https://$host" \
    "${API_EXTRA[@]}" --data-binary @- -o "$WORK/api.body" -w '%{http_code}' "https://$host/api/v1$p") || code=000
  printf '%s' "$code" >"$WORK/api.code"
  cat "$WORK/api.body"
}
api_ok() { # METHOD PATH [JSON]: fail unless 2xx; log method, path and code only (bodies hold install commands and secrets)
  api "$@"
  local code; code=$(cat "$WORK/api.code")
  log "api $1 $2 -> $code"
  [[ $code =~ ^2 ]] || { log "the answer was not 2xx"; return 1; }
}

# admin_session: first login, forced password change, TOTP enrolment, second login. Idempotent through the state files.
admin_session() {
  if [ -n "$(state_get admin_ready)" ]; then admin_relogin; return; fi
  local otp pw secret code
  otp=$(vms panel <<'EOF'
cat /etc/ctrlz/bootstrap-password
EOF
)
  secret_add "$otp"
  # No `head` at the end of the pipe: with pipefail a reader that quits early would turn a good password into status 141.
  pw=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')A9z
  secret_add "$pw"
  state_set admin_password "$pw"
  rm -f "$WORK/jar"
  api_ok POST /auth/login "$(jq -cn --arg u "$ADMIN_USER" --arg p "$otp" '{username:$u,password:$p}')" >/dev/null
  api_ok POST /me/password "$(jq -cn --arg c "$otp" --arg n "$pw" '{current_password:$c,new_password:$n}')" >/dev/null
  secret=$(api_ok POST /me/totp/setup '{}' | jq -r .secret)
  [ -n "$secret" ] && [ "$secret" != null ] || return 1
  secret_add "$secret"
  state_set totp_secret "$secret"
  code=$(totp_code "$secret")
  api_ok POST /me/totp/confirm "$(jq -cn --arg c "$code" '{code:$c}')" >/dev/null
  state_set admin_ready 1
  admin_relogin
}
admin_relogin() {
  local pw secret code
  pw=$(state_get admin_password); secret=$(state_get totp_secret)
  rm -f "$WORK/jar"
  code=$(totp_code "$secret")
  api_ok POST /auth/login "$(jq -cn --arg u "$ADMIN_USER" --arg p "$pw" --arg c "$code" '{username:$u,password:$p,totp_code:$c}')" >/dev/null
  admin_fresh
}
# admin_fresh opens the two hour window of `admin-fresh` routes.
admin_fresh() {
  local code; code=$(totp_code "$(state_get totp_secret)")
  api_ok POST /auth/totp/fresh "$(jq -cn --arg c "$code" '{code:$c}')" >/dev/null
}
# admin_stepup METHOD PATH: a token for one request that asks every time (D88). Prints the token on stdout, which the caller
# keeps in a variable.
admin_stepup() {
  local code; code=$(totp_code "$(state_get totp_secret)")
  api_ok POST /auth/totp/fresh "$(jq -cn --arg c "$code" --arg m "$1" --arg p "$2" '{code:$c,for:{method:$m,path:$p}}')" | jq -r .token
}

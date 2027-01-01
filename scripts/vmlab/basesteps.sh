#!/usr/bin/env bash
# The parts of the scenario `base` beside the run of p6-ops 11.6: what the install, the first sign-in, a repeated install and the
# admins' host commands promise (T-362, T-363, T-565). Sourced by steps.sh; the judges are internal/vmlab/baseparts_judge_test.go.
# As there, a step records what it saw and never decides: it fails only when the harness itself cannot go on. shellcheck
# disable=SC2086

# ---- install --check on the real host (10.10.1, 9.3 step 1) --------------------------------------------------------------
# check_install: before the first install, `install --check` as an operator types it, through server.sh: once as the host is (it
# must end 0 and change nothing), and once with sshd moved to port 2222, where it must end 37 because the panel's firewall opens
# TCP 22 alone. Each run hashes the host before and after it on the host itself. It is called from step_install_panel, which
# never fails on it: a check that misbehaves must not take the whole run with it.
check_install() { # HOSTTOOL_SHA ROOTHASH
  local c
  mkdir -p "$OUT/install"
  : >"$OUT/install/check.tsv"
  for c in ready ssh2222; do
    vms panel "$RD" "$1" "$2" "$PANEL_HOST" "$ADMIN_HOST" "$PANEL_PROFILE" "$c" <<'EOF' >"$WORK/check.row" 2>/dev/null || true
d=$1 sha=$2 ph=$3 panel=$4 admin=$5 profile=$6 case=$7
drop=/etc/ssh/sshd_config.d/00-ctrlz-lab-port.conf
# On Ubuntu 24.04 ssh is socket activated: the port comes from the socket unit, which the generator writes from sshd_config at a
# daemon-reload. A socket cannot be restarted while its service is up, so both are stopped first; a session that is open keeps
# living (ssh.service has KillMode=process).
ssh_reload() {
  systemctl daemon-reload
  if systemctl is-enabled ssh.socket >/dev/null 2>&1; then
    systemctl stop ssh.service ssh.socket
    systemctl start ssh.socket
  else
    systemctl restart ssh.service
  fi
}
ssh_back() { rm -f "$drop"; ssh_reload; systemctl stop ctrlz-lab-sshback.timer >/dev/null 2>&1 || true; }
host_state() { # the files an install touches, the packages, the units and the firewall
  find /etc /opt /srv /usr/local /var/lib/ctrlz /var/lib/ctrlz-host /var/lib/ctrlz-ops \
    \( -path /etc/resolv.conf -o -path /etc/ssl -o -path /etc/mtab -o -path /etc/machine-id -o -path /etc/ld.so.cache \) -prune \
    -o -printf '%p %y %s %m %U %G %T@\n' 2>/dev/null | sort
  dpkg-query -W -f='${Package} ${Version}\n'
  systemctl list-unit-files --no-legend --no-pager | sort
  nft -s list ruleset 2>/dev/null || true
}
if [ "$case" = ssh2222 ]; then
  # The way back runs on its own too, so a session that dies in between cannot leave the host without port 22.
  systemd-run --quiet --on-active=600 --unit=ctrlz-lab-sshback /bin/sh -c \
    "rm -f $drop; systemctl daemon-reload; systemctl stop ssh.service; systemctl restart ssh.socket"
  trap ssh_back EXIT
  printf 'Port 2222\n' >"$drop"
  ssh_reload
fi
host_state >"$d/check.before"
rc=0
timeout 900 sh "$d/server.sh" panel --host-bin "$d/ctrlz-host" --host-sha256 "$sha" install --check --root-hash "$ph" \
  --root "$d/root.json" --panel-host "$panel" --admin-host "$admin" --profile "$profile" "$d/panel.ctrlz" </dev/null >"$d/check-$case.out" 2>&1 || rc=$?
host_state >"$d/check.after"
diff "$d/check.before" "$d/check.after" | head -n 40 >"$d/check-$case.diff" || true
printf '%s\t%s\t%s\t%s\n' "$case" "$rc" "$(sha256sum <"$d/check.before" | cut -d' ' -f1)" "$(sha256sum <"$d/check.after" | cut -d' ' -f1)"
EOF
    wait_ssh panel 900 || true
    awk -F'\t' 'NF == 4' "$WORK/check.row" | out_append install/check.tsv
    { cat_remote panel "$RD/check-$c.out" || true; } | out_redact | out_put "install/check-$c.out"
    { cat_remote panel "$RD/check-$c.diff" || true; } | out_redact | out_put "install/check-$c.diff"
  done
}

# ---- the fingerprint line of first-login.mdx ------------------------------------------------------------------------------------
# step_fingerprint: the line the page tells the operator to run on the server, with the lab's admin host in the place of the
# page's (TestFirstLoginFingerprintLineIsWhatTheLabRuns holds the two to each other), beside the fingerprint of the certificate
# that the client is served from outside.
step_fingerprint() {
  local doc served
  doc=$(vms panel "$ADMIN_HOST" <<'EOF'
echo | openssl s_client -connect 127.0.0.1:443 -servername "$1" 2>/dev/null | openssl x509 -noout -issuer -sha256 -fingerprint
EOF
) || doc=
  served=$(vm client "openssl s_client -connect ${IP4[panel]}:443 -servername $ADMIN_HOST </dev/null 2>/dev/null | openssl x509 -noout -sha256 -fingerprint") || served=
  {
    printf 'issuer\t%s\n' "$(sed -n 's/^issuer=//p' <<<"$doc" | head -n 1)"
    printf 'doc\t%s\n' "$(sed -n 's/^.*Fingerprint=//p' <<<"$doc" | head -n 1)"
    printf 'served\t%s\n' "$(sed -n 's/^.*Fingerprint=//p' <<<"$served" | head -n 1)"
  } | out_put fingerprint.tsv
}

# ---- the sign-in pages of the two dashboards --------------------------------------------------------------------------------------
# step_dashboards: /fa/login of both hosts with everything the page and its stylesheets ask a browser to load, from the client,
# which has no way out. The judge reads the saved page, sheets and headers itself and holds every reference and the page's
# Content-Security-Policy to hosts of the lab; the script only fetches what is on the lab's own host. The page and its
# stylesheets hold compiled HeroUI Pro code and the log directory becomes a public artifact, so those two go to the private
# folder of the run, which the judge reads on the same machine (CTRLZ_VMLAB_PRIVATE). The headers and the list of answers are
# evidence that may be published.
step_dashboards() {
  local h name host f
  for h in panel:$PANEL_HOST admin:$ADMIN_HOST; do
    name=${h%%:*}; host=${h#*:}
    vm client "bash -s -- $host ${IP4[panel]} $RD/dash-$name" <<'EOF'
host=$1 ip=$2 d=$3
rm -rf "$d"; mkdir -p "$d"
get() { curl -sk --max-time 30 --resolve "$host:443:$ip" -D "$3" -o "$2" -w '%{http_code}' "https://$host$1" || true; }
ctype() { sed -n 's/^[Cc]ontent-[Tt]ype: *//p' "$1" | tr -d '\r' | head -n 1; }
row() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$(stat -c %s "$3" 2>/dev/null || echo 0)" "$(ctype "$4")" >>"$d/refs.tsv"; }
: >"$d/refs.tsv"; : >"$d/page.css"
code=$(get /fa/login "$d/page.html" "$d/page.headers")
row /fa/login "$code" "$d/page.html" "$d/page.headers"
# The references of the page's tags. Only the lab's own host is fetched: another one would be a finding, not a fetch.
grep -oE '<(script|link|img|source)[^>]*>' "$d/page.html" | grep -oE ' (src|href)="[^"]*"' |
  sed -e 's/^ [a-z]*="//' -e 's/"$//' -e 's/&amp;/\&/g' | sort -u >"$d/tags"
n=0
while read -r r; do
  p=$r
  case $p in "https://$host/"*) p=${p#"https://$host"} ;; //*) continue ;; /*) ;; *) continue ;; esac
  n=$((n + 1))
  code=$(get "$p" "$d/one$n" "$d/one$n.headers")
  row "$p" "$code" "$d/one$n" "$d/one$n.headers"
  case $(ctype "$d/one$n.headers") in
    text/css*)
      { printf '/* lab: %s */\n' "$p"; cat "$d/one$n"; echo; } >>"$d/page.css"
      # A url() or an @import is relative to its stylesheet.
      grep -oE "url\([^)]*\)|@import +(\"[^\"]*\"|'[^']*')" "$d/one$n" |
        sed -e 's/^url(//' -e 's/)$//' -e 's/^@import *//' -e "s/^[\"']//" -e "s/[\"']\$//" | sort -u >"$d/urls"
      while read -r u; do
        case $u in data:* | http:* | https:* | //* | '' | '#'*) continue ;; /*) q=$u ;; *) q=$(realpath -ms "$(dirname "$p")/$u") ;; esac
        q=${q%%#*}
        n=$((n + 1))
        code=$(get "$q" "$d/one$n" "$d/one$n.headers")
        row "$q" "$code" "$d/one$n" "$d/one$n.headers"
      done <"$d/urls"
      ;;
  esac
done <"$d/tags"
exit 0
EOF
    mkdir -p "$WORK/private/dashboards"
    for f in page.html:html page.css:css; do
      { vm client "cat $RD/dash-$name/${f%%:*}" || true; } >"$WORK/private/dashboards/$name.${f#*:}"
    done
    for f in page.headers:headers refs.tsv:tsv; do
      { vm client "cat $RD/dash-$name/${f%%:*}" || true; } | out_put "dashboards/$name.${f#*:}"
    done
  done
}

# ---- the repeated install, three ways, on the running panel -------------------------------------------------------------------------
way_fact() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:--}" | out_append install/ways.tsv; }

# way_ids: the ID and the start time of every long-running container, one "service id started" a line.
way_ids() {
  vms panel $PANEL_SERVICES <<'EOF'
for s in "$@"; do
  for c in $(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter "label=com.docker.compose.service=$s" --filter label=com.docker.compose.oneoff=False); do
    docker inspect -f "$s {{.Id}} {{.State.StartedAt}}" "$c"
  done
done
EOF
}

# way_compare CASE BEFORE AFTER: which services have a new container (recreated) and which were restarted in place.
way_compare() {
  local out
  out=$(awk 'NR == FNR { id[$1] = $2; at[$1] = $3; next }
    { seen[$1] = 1; if (id[$1] != $2) print "recreated " $1; else if (at[$1] != $3) print "restarted " $1 }
    END { for (k in id) if (!seen[k]) print "recreated " k }' "$2" "$3" | sort)
  way_fact "$1" recreated "$(sed -n 's/^recreated //p' <<<"$out" | paste -sd, -)"
  way_fact "$1" restarted "$(sed -n 's/^restarted //p' <<<"$out" | paste -sd, -)"
}

way_release_sha() { # FILE under deploy/compose/caddy of the release in use
  vms panel "$1" <<'EOF'
sha256sum "/opt/ctrlz/current/deploy/compose/caddy/$1" | cut -d' ' -f1
EOF
}
way_container_sha() {
  vms panel <<'EOF'
c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=caddy --filter label=com.docker.compose.oneoff=False)
docker exec "$c" sha256sum /etc/caddy/Caddyfile | cut -d' ' -f1
EOF
}
# way_bootstrap: when the first admin's password file was last written, its size, mode and owner; never its content.
way_bootstrap() {
  vms panel <<'EOF'
stat -c '%y %s %a %U' /etc/ctrlz/bootstrap-password
EOF
}
way_chrony() {
  vms panel <<'EOF'
grep '^server ' /etc/chrony/chrony.conf | paste -sd';' -
EOF
}
# way_claim: the claim page of a made-up code as a browser asks for it: its status, then the sha256 of what came back.
way_claim() {
  local code
  code=$(printf 'a%.0s' $(seq 1 26))
  vm client "curl -sk --max-time 20 -H 'Accept: text/html' --resolve $CLAIM_HOST:443:${IP4[panel]} -o $RD/claim.html -w '%{http_code}\n' https://$CLAIM_HOST/c/$code; sha256sum $RD/claim.html | cut -d' ' -f1"
}

# The probe of the client that asks both nodes twice a second while an install runs: a repeated install must lose no question.
way_dns_start() {
  vm client "cat >$RD/ways-dnsloop.sh" <<'EOF'
d=$1 name=$2; shift 2
: >"$d/ways-dns.tsv"
end=$(( SECONDS + 3600 ))
while [ ! -e "$d/ways-dns.stop" ] && [ "$SECONDS" -lt "$end" ]; do
  for ip in "$@"; do
    r=$(python3 "$d/client-tools.py" query plain "$ip" "$name" 2>/dev/null) || r=$(printf 'FAIL\t-')
    printf '%s\t%s\n' "$ip" "$r" >>"$d/ways-dns.tsv"
  done
  sleep 0.5
done
: >"$d/ways-dns.done"
EOF
  vm client "rm -f $RD/ways-dns.stop $RD/ways-dns.done; nohup bash $RD/ways-dnsloop.sh $RD $PROBE_NAME ${DNS_IP[node1]} ${DNS_IP[node2]} >/dev/null 2>&1 </dev/null &"
}
way_dns_stop() { # CASE
  local rows
  rows=$(vm client "touch $RD/ways-dns.stop; for i in \$(seq 1 150); do [ -e $RD/ways-dns.done ] && break; sleep 0.2; done; cat $RD/ways-dns.tsv") || rows=
  way_fact "$1" asked-node1 "$(awk -F'\t' -v ip="${DNS_IP[node1]}" '$1 == ip { n++ } END { print n + 0 }' <<<"$rows")"
  way_fact "$1" asked-node2 "$(awk -F'\t' -v ip="${DNS_IP[node2]}" '$1 == ip { n++ } END { print n + 0 }' <<<"$rows")"
  way_fact "$1" lost "$(awk -F'\t' -v want="${DNS_IP[node1]}" 'NF && ($2 != "NOERROR" || $3 != want) { n++ } END { print n + 0 }' <<<"$rows")"
}

# way_install CASE [OPTION...]: the install of the same release again, as an operator types it: its words to install/ways-CASE.out,
# and its exit code and the panel's health as facts. The words stay in $WORK/way.out for way_after.
way_install() {
  local rc c=$1
  shift
  # typed_run: a backup timer may hold the host lock (exit 31), and then the command is typed again, as an operator would.
  { declare -f typed_run; cat <<'EOF'; } | vms panel "$RD" "$(host_sha)" "$(state_get root_hash)" "$PANEL_HOST" "$ADMIN_HOST" "${IP4[panel]}" "$ADMIN_USER" "$PANEL_PROFILE" "$@" >"$WORK/way.out" 2>&1 || true
d=$1 sha=$2 ph=$3 panel=$4 admin=$5 hub=$6 user=$7 profile=$8
shift 8
rc=0
typed_run timeout 1800 sh "$d/server.sh" panel --host-bin "$d/ctrlz-host" --host-sha256 "$sha" install --root-hash "$ph" --root "$d/root.json" \
  --hub-host "$hub" --panel-host "$panel" --admin-host "$admin" --profile "$profile" --admin-username "$user" "$@" "$d/panel.ctrlz" </dev/null || rc=$?
echo "vmlab-rc=$rc"
EOF
  out_redact <"$WORK/way.out" | out_put "install/ways-$c.out"
  rc=$(sed -n 's/^vmlab-rc=//p' "$WORK/way.out" | tail -n 1)
  way_fact "$c" rc "$rc"
  way_fact "$c" healthy "$(panel_healthy_soon)"
}

# way_after CASE: what the install did to the containers listed before it (way_ids, in $WORK/ids.before) and to the first admin.
way_after() {
  way_ids >"$WORK/ids.after" || true
  # The counts, so that a list that could not be read never reads as "nothing was made again".
  way_fact "$1" services-before "$(grep -c . "$WORK/ids.before" || true)"
  way_fact "$1" services-after "$(grep -c . "$WORK/ids.after" || true)"
  way_compare "$1" "$WORK/ids.before" "$WORK/ids.after"
  way_fact "$1" admin-exists "$(grep -c 'the first admin exists already' "$WORK/way.out" || true)"
}

# way_run CASE [OPTION...]: way_install with the DNS probe running, and what came of it.
way_run() {
  local out c=$1
  shift
  way_ids >"$WORK/ids.before" || true
  way_dns_start
  sleep 5
  way_install "$c" "$@"
  sleep 5
  way_dns_stop "$c"
  way_after "$c"
  out=$(way_claim) || out=
  way_fact "$c" claim-status "$(sed -n 1p <<<"$out")"
  way_fact "$c" claim-sha "$(sed -n 2p <<<"$out")"
}

# step_repeat_ways: unchanged, with two bound files damaged, and without --ntp. The first install wrote the client as the time
# source (scenario_base sets LAB_BASE), so what a repeat keeps or drops can be seen.
step_repeat_ways() {
  local out
  mkdir -p "$OUT/install"
  : >"$OUT/install/ways.tsv"
  vm client "mkdir -p $RD"
  put_client_tools
  way_fact before claim-sha "$(way_release_sha claim/index.html)"
  way_fact before caddyfile-sha "$(way_release_sha Caddyfile)"
  way_fact before chrony "$(way_chrony)"
  way_fact before bootstrap-file "$(way_bootstrap)"

  way_run unchanged --ntp "${IP4[client]}"
  way_fact unchanged chrony "$(way_chrony)"
  # An install over an admin that exists leaves the password file of the first one as it is (10.10.1).
  way_fact unchanged bootstrap-file "$(way_bootstrap)"

  vms panel "$RD" <<'EOF'
cd /opt/ctrlz/current/deploy/compose/caddy
cp -p Caddyfile "$1/kept-Caddyfile"
cp -p claim/index.html "$1/kept-claim.html"
printf '\n# vmlab: damaged\n' >>Caddyfile
printf '\n<!-- vmlab: damaged -->\n' >>claim/index.html
EOF
  # The positive control: the container serves the damage before the repair, so what is judged after it is the repair.
  out=$(way_claim) || out=
  way_fact damaged seen-claim-sha "$(sed -n 2p <<<"$out")"
  way_fact damaged seen-caddyfile-sha "$(way_container_sha)"
  way_run damaged --ntp "${IP4[client]}"
  way_fact damaged file-claim-sha "$(way_release_sha claim/index.html)"
  way_fact damaged file-caddyfile-sha "$(way_release_sha Caddyfile)"
  way_fact damaged container-caddyfile-sha "$(way_container_sha)"
  # A repair that failed must not leave the later steps with a damaged panel.
  vms panel "$RD" <<'EOF'
cd /opt/ctrlz/current/deploy/compose/caddy
cmp -s "$1/kept-Caddyfile" Caddyfile || cat "$1/kept-Caddyfile" >Caddyfile
cmp -s "$1/kept-claim.html" claim/index.html || cat "$1/kept-claim.html" >claim/index.html
EOF

  way_run no-ntp
  way_fact no-ntp chrony "$(way_chrony)"
  way_fact no-ntp kept-said "$(grep -c 'time sources of the earlier install are kept' "$WORK/way.out" || true)"
}

# ---- the admins' host commands (p7-admin-ops 10.10) ------------------------------------------------------------------------------------
vfact() { printf '%s\t%s\t%s\n' "$1" "$2" "${3:--}" | out_append verbs/results.tsv; }

# hunt_add VALUE: a password or a seed of this step: it is searched for at the end, and no judge may find it in the logs. The value
# goes by the shell's builtin printf only, so it is in no command line.
hunt_add() {
  [ -n "$1" ] || return 0
  printf '%s\n' "$1" >>"$WORK/hunt.patterns"
  secret_add "$1"
}
fresh_password() { local pw; pw=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+=')A9z; hunt_add "$pw"; printf '%s' "$pw"; }
# fresh_key: an sms.ir API key of the lab, random to its last character, because the hint the panel shows is its last four.
fresh_key() { local k; k=$(head -c 24 /dev/urandom | base64 -w0 | tr -d '/+='); hunt_add "$k"; printf '%s' "$k"; }

# vpace: the admin's sign-in routes take five requests a minute from one network (p1-auth), so sign-ins are 13 s apart.
vpace() {
  local last
  last=$(state_get verbs_login)
  while [ -n "$last" ] && [ $(( $(now) - last )) -lt 13 ]; do sleep 1; done
  state_set verbs_login "$(now)"
}
vapi() { local API_JAR=$WORK/vjar; api "$@"; }
# vlogin PASSWORD [TOTP_SECRET]: one sign-in with a fresh cookie jar (a device marker of an earlier one has its own budget); prints
# the status. The code is made after the wait, so it is not stale.
vlogin() {
  local code body
  vpace
  rm -f "$WORK/vjar"
  if [ -n "${2:-}" ]; then
    code=$(totp_code "$2")
    body=$(jq_secret '{username: input, password: input, totp_code: input}' "$ADMIN_USER" "$1" "$code")
  else
    body=$(jq_secret '{username: input, password: input}' "$ADMIN_USER" "$1")
  fi
  vapi POST /auth/login "$body" >/dev/null
  cat "$WORK/api.code"
}
# vcode: the error code of the last answer of vlogin: a 429 of the account's budget and one of the network's rate look the same
# by their status.
vcode() { jq -r '.code // "-"' "$WORK/api.body" 2>/dev/null || echo unread; }
vchange() { # OLD NEW: the forced password change of the session of vlogin; prints the status
  vapi POST /me/password "$(jq_secret '{current_password: input, new_password: input}' "$1" "$2")" >/dev/null
  cat "$WORK/api.code"
}
# vrelogin: the admin's own session again; prints 200, or what the sign-in answered.
vrelogin() {
  vpace
  if admin_relogin >/dev/null; then echo 200; else cat "$WORK/api.code"; fi
}
vnotice() { # KIND: 1 when the admin's session is shown the notice
  api GET /me | jq -r --arg k "$1" 'if any(.notices[]?; .kind == $k) then 1 else 0 end' 2>/dev/null || echo unread
}

# The commands as an operator types them: in a terminal of an SSH session (ssh -t), with sudo. The input stays open, as a
# terminal's does, through a pipe the step holds.
# A pipe of its own for each command: a byte that one command left unread (a Ctrl-C that came after its end) must not reach the
# next.
tty_open() {
  [ -z "${TTY_FD:-}" ] || exec {TTY_FD}>&-
  rm -f "$WORK/tty.in"; mkfifo "$WORK/tty.in"; exec {TTY_FD}<>"$WORK/tty.in"
}
tty_run() { # OUTFILE COMMAND: prints the exit status, 124 when the lab's 120 s ran out
  local rc=0 i=0
  tty_open
  while :; do
    rc=0
    timeout 120 ssh -tt "${SSH_OPTS[@]}" "ubuntu@${IP4[panel]}" "$2" <&"$TTY_FD" >"$1" 2>&1 || rc=$?
    # 31: a backup timer holds the host lock and nothing was done; the command is typed again.
    [ "$rc" = 31 ] && [ "$i" -lt 30 ] || break
    i=$((i + 1))
    sleep 10
  done
  echo "$rc"
}
# lock_free: waits until no host command and no backup timer holds the host lock, before a command that is launched only once.
lock_free() {
  vms panel <<'EOF' || true
flock -w 600 /run/ctrlz-host.lock true
EOF
}
# tty_text FILE: the lines of a terminal as a person reads them. Compose draws its progress there and ends it with a cursor code and no
# newline, so the first line of the command itself begins with that code.
tty_text() { tr -d '\r' <"$1" | sed 's/\x1b\[[0-9;?]*[A-Za-z]//g'; }

# read_reset CASE OUTFILE: the file the command named, its mode and owner, and the password in it (left in VOTP).
read_reset() {
  local file got
  file=$(tty_text "$2" | sed -n 's/^.*is in \(\/run\/ctrlz\/admin-otp\/[A-Za-z0-9-]*\) (root only.*$/\1/p' | head -n 1)
  got=$(vms panel "$file" <<'EOF'
stat -c '%a %U' "$1" && sed -n 's/^one-time password: //p' "$1"
EOF
) || got=
  vfact "$1" file-mode "$(sed -n 1p <<<"$got")"
  VOTP=$(sed -n 2p <<<"$got")
  hunt_add "$VOTP"
}

# A watcher on the panel waits for the one-off container of the next command and freezes it the moment it starts, so that what is
# looked at and what is interrupted is a reset in progress and not one that is over. In mode `resume` it writes what it sees and
# lets the container go on; in mode `hold` it stays frozen for the interruption.
watch_start() { # MODE CASE
  : >"$WORK/watch.out"
  vms panel "$RD" "$1" "$2" >"$WORK/watch.out" 2>"$WORK/watch.err" <<'EOF' &
d=$1/hunt mode=$2 case=$3
# The events are asked from now on; a second later, so that no one-off of the command before is among them.
sleep 1
since=$(date +%s)
echo ready
id=
read -r -t 120 id < <(timeout 150 docker events --since "$since" --filter type=container --filter event=start \
  --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin-cli --filter label=com.docker.compose.oneoff=True \
  --format '{{.Actor.ID}}' </dev/null) || true
paused=0
if [ -n "$id" ]; then
  for i in $(seq 1 40); do
    docker pause "$id" >/dev/null 2>&1 && { paused=1; break; }
    docker inspect "$id" >/dev/null 2>&1 || break
    sleep 0.05
  done
fi
printf '%s\tseen\t%s\n' "$case" "$paused"
[ "$paused" = 1 ] || exit 0
# The one-off is removed when it ends, so what the search for passwords reads of it is read now.
docker inspect "$id" >>"$d/inspect.txt"
docker logs "$id" >>"$d/logs.txt" 2>&1
[ "$mode" = resume ] || exit 0
fact() { printf '%s\t%s\t%s\n' "$case" "$1" "${2:--}"; }
fact readonly "$(docker inspect -f '{{.HostConfig.ReadonlyRootfs}}' "$id")"
fact writable "$(docker inspect -f '{{range .Mounts}}{{if .RW}}{{println .Destination}}{{end}}{{end}}' "$id" | grep . | sort | paste -sd, -)"
fact secrets "$(docker inspect -f '{{range .Mounts}}{{println .Destination}}{{end}}' "$id" | grep -c '^/run/secrets/')"
ps -eo pgid,stat,args --no-headers >"$d/pgroup.txt"
# The shell of host-compose.sh and the compose client run in the host tool's process group, and none of the three is stopped (T),
# which a background job that reads the terminal would be.
awk '
  $3 ~ /(^|\/)ctrlz$/ && $4 == "admin" { tool = $1; if ($2 ~ /^T/) stopped++ }
  /host-compose\.sh admin-/ { sh[++ns] = $1; if ($2 ~ /^T/) stopped++ }
  /compose/ && /ctrlz-admin-run-/ { dc[++nc] = $1; if ($2 ~ /^T/) stopped++ }
  function judge(a, n,   i) { if (!n || tool == "") return "missing"; for (i = 1; i <= n; i++) if (a[i] != tool) return "other"; return "same" }
  END { print "pgroup-sh " judge(sh, ns); print "pgroup-compose " judge(dc, nc); print "stopped " stopped + 0 }
' "$d/pgroup.txt" | while read -r k v; do fact "$k" "$v"; done
docker unpause "$id" >/dev/null
EOF
  WATCH_PID=$!
  local i=0
  until grep -qx ready "$WORK/watch.out" 2>/dev/null || [ "$i" -ge 300 ]; do sleep 0.2; i=$((i + 1)); done
}
watch_seen() { # waits until the watcher has looked
  local i=0
  until grep -q $'\tseen\t' "$WORK/watch.out" 2>/dev/null || [ "$i" -ge 600 ]; do sleep 0.2; i=$((i + 1)); done
}
watch_end() {
  wait "$WATCH_PID" || true
  awk -F'\t' 'NF == 3' "$WORK/watch.out" | out_append verbs/results.tsv
  # Why nothing was seen, when nothing was: what docker said to the watcher.
  out_append verbs/watch-err.txt <"$WORK/watch.err"
}

verbs_left() { # CASE: what an ended command may not leave behind
  vms panel "$1" <<'EOF' | out_append verbs/results.tsv
# The one-offs of the admin commands alone: a backup timer may run one of its own at this moment.
printf '%s\tleft-containers\t%s\n' "$1" "$(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin-cli --filter label=com.docker.compose.oneoff=True | wc -l)"
printf '%s\tleft-dirs\t%s\n' "$1" "$(find /run -maxdepth 1 -name 'ctrlz-otp.*' | wc -l)"
EOF
}

# The admin service is not changed by any command: read-only root and the same mounts before and after.
admin_service() {
  vms panel <<'EOF'
c=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin --filter label=com.docker.compose.oneoff=False)
docker inspect -f '{{.HostConfig.ReadonlyRootfs}} {{range .Mounts}}{{.Destination}}:{{.RW}};{{end}}' "$c"
EOF
}

# ---- the searches for the passwords: every ps line, the environment of every process of the commands, the journal, the logs and
# the inspect output of every container, and the audit rows. A control value that is not a secret is put into each source while
# the capture runs, and the same search must find it: a search that reads nothing would otherwise pass.
hunt_start() { # CONTROL
  vms panel "$RD" "$1" <<'EOF'
d=$1/hunt c=$2
rm -rf "$d"; mkdir -p "$d"; chmod 700 "$d"
: >"$d/inspect.txt"; : >"$d/logs.txt"
cat >"$d/capture.sh" <<'CAPTURE'
d=$1
declare -A seen
end=$(( SECONDS + 3600 ))
while [ ! -e "$d/stop" ] && [ "$SECONDS" -lt "$end" ]; do
  ps -eo pid,ppid,pgid,stat,args --no-headers >>"$d/ps.txt"
  # The environment of each process of the commands, once: the compose client and the containers' processes among them.
  while read -r pid rest; do
    key="$pid $rest"
    [ -z "${seen[$key]:-}" ] || continue
    seen[$key]=1
    { printf '== %s\n' "$pid"; tr '\0' '\n' <"/proc/$pid/environ"; } >>"$d/environ.txt" 2>/dev/null
  done < <(ps -eo pid=,args= | grep -E 'docker|compose|ctrlz|sudo')
  sleep 0.2
done
: >"$d/done"
CAPTURE
nohup bash "$d/capture.sh" "$d" >/dev/null 2>&1 </dev/null &
sleep 1
VMLAB_CONTROL=$c sh -c 'sleep 3; :' ctrlz-vmlab-control "$c"
logger -t vmlab-control "$c"
img=$(docker inspect -f '{{.Config.Image}}' "$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=caddy --filter label=com.docker.compose.oneoff=False)")
docker rm -f vmlab-control >/dev/null 2>&1 || true
docker run --name vmlab-control --pull never --network none --label "vmlab.control=$c" --entrypoint sh "$img" -c "echo $c" >/dev/null
EOF
}

hunt_run() { # CONTROL
  vms panel "$RD" <<'EOF'
d=$1/hunt
: >"$d/stop"
for i in $(seq 1 150); do [ -e "$d/done" ] && break; sleep 0.2; done
EOF
  # Every password file the host still holds, beside what the step used; the first install's file is the panel's own.
  vm panel "sudo -n sh -c 'umask 077; cat >$RD/hunt/patterns'" <"$WORK/hunt.patterns"
  vfact hunt patterns "$(grep -c . "$WORK/hunt.patterns" || true)"
  vms panel "$RD" "$1" <<'EOF' | out_put verbs/hunt.tsv
d=$1/hunt c=$2
cd "$d" || exit 1
sed -n 's/^one-time password: //p' /etc/ctrlz/bootstrap-password /run/ctrlz/admin-otp/* >>patterns 2>/dev/null
sed -i '/^$/d' patterns
journalctl --no-pager -o short >journal.txt
for c2 in $(docker ps -aq); do docker logs "$c2" >>logs.txt 2>&1; done
docker inspect $(docker ps -aq) >>inspect.txt
pg=$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=postgres --filter label=com.docker.compose.oneoff=False)
docker exec -u postgres "$pg" psql -h /var/run/postgresql -d ctrlz -XAt -v ON_ERROR_STOP=1 -c 'SELECT row_to_json(a)::text FROM ctrlz.audit_log a' >audit.txt
printf '%s\n' "$c" >control.pattern
# The audit rows take no planted value: the row of a reset of this run is their control.
printf 'admin.password_reset_cli\n' >audit.pattern
for src in ps environ journal logs inspect audit; do
  pat=control.pattern
  [ "$src" != audit ] || pat=audit.pattern
  printf '%s\t%s\t%s\t%s\n' "$src" "$(wc -l <"$src.txt")" "$(grep -a -c -F -f "$pat" "$src.txt" || true)" "$(grep -a -c -F -f patterns "$src.txt" || true)"
done
rm -f patterns ps.txt environ.txt journal.txt logs.txt inspect.txt audit.txt pgroup.txt
docker rm -f vmlab-control >/dev/null 2>&1 || true
EOF
}

# The cases, each from a signed-in state of its own; a case that fails leaves its rows out or wrong and the next one runs.
verbs_reset_password() {
  local secret new out=$WORK/tty.out
  secret=$(state_get totp_secret)
  # The control of the refusal below: the same password and authenticator sign in before the reset.
  vfact reset-password before "$(vlogin "$(state_get admin_password)" "$secret")"
  lock_free
  watch_start resume reset-password
  vfact reset-password rc "$(tty_run "$out" "sudo ctrlz admin reset-password --user $ADMIN_USER")"
  watch_end
  read_reset reset-password "$out"
  vfact reset-password old "$(vlogin "$(state_get admin_password)" "$secret")"
  vfact reset-password one-time "$(vlogin "$VOTP" "$secret")"
  new=$(fresh_password)
  vfact reset-password change "$(vchange "$VOTP" "$new")"
  state_set admin_password "$new"
  vfact reset-password sign-in "$(vrelogin)"
  vfact reset-password notice "$(vnotice password_reset)"
  verbs_left reset-password
}

verbs_reset_totp() {
  local oldpw oldsecret secret new out=$WORK/tty.out
  oldpw=$(state_get admin_password)
  oldsecret=$(state_get totp_secret)
  vfact reset-totp rc "$(tty_run "$out" "sudo ctrlz admin reset-totp --user $ADMIN_USER")"
  read_reset reset-totp "$out"
  vfact reset-totp old "$(vlogin "$oldpw" "$oldsecret")"
  # The authenticator is forgotten: the one-time password alone opens the enrolment.
  vfact reset-totp one-time "$(vlogin "$VOTP")"
  new=$(fresh_password)
  vfact reset-totp change "$(vchange "$VOTP" "$new")"
  secret=$(vapi POST /me/totp/setup '{}' | jq -r '.secret // empty')
  hunt_add "$secret"
  vapi POST /me/totp/confirm "$(jq_secret '{code: input}' "$(totp_code "$secret")")" >/dev/null
  vfact reset-totp enrol "$(cat "$WORK/api.code")"
  state_set admin_password "$new"
  state_set totp_secret "$secret"
  vfact reset-totp old-authenticator "$(vlogin "$new" "$oldsecret")"
  vfact reset-totp sign-in "$(vrelogin)"
  vfact reset-totp notice "$(vnotice totp_reset)"
  verbs_left reset-totp
}

verbs_lockout() {
  local pw secret i codes="" out=$WORK/tty.out
  pw=$(state_get admin_password)
  secret=$(state_get totp_secret)
  # A good sign-in first: no failure of an earlier case may count against this one.
  vrelogin >/dev/null
  for i in 1 2 3 4 5; do codes="$codes$(vlogin "wrong-password-$i"),"; done
  vfact lockout wrong "${codes%,}"
  vfact lockout sixth "$(vlogin wrong-password-6) $(vcode)"
  vfact lockout right-locked "$(vlogin "$pw" "$secret") $(vcode)"
  vfact lockout unlock-rc "$(tty_run "$out" "sudo ctrlz admin unlock --user $ADMIN_USER")"
  # The terminal as it is, with its codes made visible: this command prints no secret.
  cat -v "$out" | out_put verbs/unlock.txt
  vfact lockout unlock-said "$(tty_text "$out" | grep -cx unlocked || true)"
  vfact lockout after "$(vlogin "$pw" "$secret")"
}

# sms_put KEY: stages an sms.ir key through the API and prints the fingerprint the answer gives.
sms_put() {
  api PUT /sms/gateways/sms_ir "$(jq_secret '{credentials: {api_key: input}}' "$1")" | jq -r '.pending_fingerprint // empty'
}
sms_row() { api GET /sms/gateways | jq -r '.items[]? | select(.provider == "sms_ir") | '"$1"; }
sms_pending() { # OUTFILE: the terminal's `sms pending`; prints its status
  tty_run "$1" "sudo ctrlz admin sms pending"
}

verbs_sms() {
  local keya keyb fp hint wrong text out=$WORK/tty.out
  vrelogin >/dev/null
  keya=$(fresh_key)
  fp=$(sms_put "$keya")
  vfact sms stage-a "$(cat "$WORK/api.code")"
  hint=${keya: -4}
  vfact sms pending-rc "$(sms_pending "$out")"
  text=$(tty_text "$out")
  vfact sms pending-shows "$(grep -cx "sms_ir: hint \"$hint\", first credentials of this gateway" <<<"$text" || true)"
  case $text in *"$keya"*) vfact sms pending-hides-key 0 ;; *) vfact sms pending-hides-key 1 ;; esac
  wrong=$(tr '0123456789abcdef' '123456789abcdef0' <<<"$fp")
  vfact sms wrong-rc "$(tty_run "$out" "sudo ctrlz admin sms confirm sms_ir --hint '$hint' --fingerprint $wrong")"
  vfact sms wrong-said "$(tty_text "$out" | grep -c 'nothing to confirm' || true)"
  vfact sms still-pending "$(sms_row '.pending_confirmation == true' || true)"
  vfact sms confirm-rc "$(tty_run "$out" "sudo ctrlz admin sms confirm sms_ir --hint '$hint' --fingerprint $fp")"
  sms_pending "$out" >/dev/null
  vfact sms cleared "$(tty_text "$out" | grep -cx 'no gateway credentials wait for a confirmation' || true)"
  vfact sms active-hint "$([ "$(sms_row '.hint // empty' || true)" = "$hint" ] && echo 1 || echo 0)"
  keyb=$(fresh_key)
  sms_put "$keyb" >/dev/null
  vfact sms stage-b "$(cat "$WORK/api.code")"
  sms_pending "$out" >/dev/null
  vfact sms pending-replace "$(tty_text "$out" | grep -cx "sms_ir: hint \"${keyb: -4}\", replace the active credentials" || true)"
  vfact sms discard-rc "$(tty_run "$out" "sudo ctrlz admin sms discard sms_ir")"
  sms_pending "$out" >/dev/null
  vfact sms discarded "$(tty_text "$out" | grep -cx 'no gateway credentials wait for a confirmation' || true)"
  vfact sms hint-kept "$([ "$(sms_row '.hint // empty' || true)" = "$hint" ] && echo 1 || echo 0)"
}

# One Ctrl-C into a reset that is in progress: the tool ends with its 1 and the text that says the reset may have been made, no
# one-off and no run directory stays, and the next reset works.
verbs_ctrl_c() {
  local secret new pid rc=0 out=$WORK/tty.out
  secret=$(state_get totp_secret)
  lock_free
  watch_start hold ctrl-c
  tty_open
  timeout 120 ssh -tt "${SSH_OPTS[@]}" "ubuntu@${IP4[panel]}" "sudo ctrlz admin reset-password --user $ADMIN_USER" <&"$TTY_FD" >"$out" 2>&1 &
  pid=$!
  watch_seen
  sleep 1
  printf '\003' >&"$TTY_FD"
  wait "$pid" || rc=$?
  watch_end
  vfact ctrl-c rc "$rc"
  vfact ctrl-c said "$(tty_text "$out" | grep -c 'ctrlz admin reset-password: failed; the reset may have been made' || true)"
  verbs_left ctrl-c
  vfact ctrl-c next-rc "$(tty_run "$out" "sudo ctrlz admin reset-password --user $ADMIN_USER")"
  read_reset ctrl-c "$out"
  vfact ctrl-c next-one-time "$(vlogin "$VOTP" "$secret")"
  new=$(fresh_password)
  vfact ctrl-c next-change "$(vchange "$VOTP" "$new")"
  state_set admin_password "$new"
}

# The SSH session of a reset dies one second in (its client is killed): the tool ends on its own, and the next unlock leaves no
# one-off and no run directory.
verbs_cut() {
  local pid gone out=$WORK/tty.out
  lock_free
  watch_start hold cut
  tty_open
  ssh -tt "${SSH_OPTS[@]}" "ubuntu@${IP4[panel]}" "sudo ctrlz admin reset-password --user $ADMIN_USER" <&"$TTY_FD" >"$out" 2>&1 &
  pid=$!
  watch_seen
  sleep 1
  kill -9 "$pid" 2>/dev/null || true
  wait "$pid" 2>/dev/null || true
  watch_end
  gone=$(vms panel <<'EOF'
flock -w 90 /run/ctrlz-host.lock true && echo 1 || echo 0
EOF
) || gone=0
  vfact cut tool-ended "$gone"
  if [ "$gone" != 1 ]; then
    # A command that outlived its session would hold the host lock over every later step.
    vms panel <<'EOF' || true
pkill -9 -f 'ctrlz admin'
docker rm -f $(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin-cli --filter label=com.docker.compose.oneoff=True)
EOF
  fi
  vfact cut unlock-rc "$(tty_run "$out" "sudo ctrlz admin unlock --user $ADMIN_USER")"
  verbs_left cut
}

# What the cut left of the admin's password nobody knows: a last reset gives the run a password again, for the steps after.
verbs_final() {
  local new out=$WORK/tty.out
  vfact final rc "$(tty_run "$out" "sudo ctrlz admin reset-password --user $ADMIN_USER")"
  read_reset final "$out"
  vfact final one-time "$(vlogin "$VOTP" "$(state_get totp_secret)")"
  new=$(fresh_password)
  vfact final change "$(vchange "$VOTP" "$new")"
  state_set admin_password "$new"
  vfact final sign-in "$(vrelogin)"
  verbs_left final
}

step_admin_verbs() {
  local control before
  mkdir -p "$OUT/verbs"
  : >"$OUT/verbs/results.tsv"
  (umask 077; : >"$WORK/hunt.patterns")
  hunt_add "$(state_get admin_password)"
  hunt_add "$(state_get totp_secret)"
  vfact install bootstrap-password "$(vms panel <<'EOF' || echo unread
stat -c '%a %U' /etc/ctrlz/bootstrap-password
EOF
)"
  control="VMLABCONTROL$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')"
  hunt_start "$control" || log "the capture for the password search did not start"
  vrelogin >/dev/null
  before=$(admin_service) || before=unread
  verbs_reset_password || log "the reset-password case did not run to its end"
  verbs_reset_totp || log "the reset-totp case did not run to its end"
  verbs_lockout || log "the lockout case did not run to its end"
  verbs_sms || log "the sms case did not run to its end"
  verbs_ctrl_c || log "the Ctrl-C case did not run to its end"
  verbs_cut || log "the cut-session case did not run to its end"
  verbs_final || log "the final reset did not run to its end"
  vfact admin-service readonly "${before%% *}"
  vfact admin-service same-mounts "$([ "$(admin_service)" = "$before" ] && echo 1 || echo 0)"
  hunt_run "$control"
  # What a failed case may have left must not hold the host lock over the steps after this one; what was left is recorded above.
  vms panel <<'EOF' || true
pkill -9 -f 'ctrlz admin' || true
c=$(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=admin-cli --filter label=com.docker.compose.oneoff=True)
[ -z "$c" ] || docker rm -f $c
EOF
}

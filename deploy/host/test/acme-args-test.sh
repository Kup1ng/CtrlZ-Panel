#!/bin/bash
# What ../ctrlz-acme-renew refuses before it touches anything, and when it arms the renew timer. No Docker call is made, and the
# live volume is never opened: every case ends in a refusal, or runs one function with a stub in place of systemctl.
#
# Run (root or not, on the server or any host with bash, flock and coreutils):   bash deploy/host/test/acme-args-test.sh
HERE=$(cd "$(dirname "$0")" && pwd)
. "$HERE/acme-test-lib.sh"

TESTCA=https://ca.test.invalid/directory
echo "== arguments"
expect_rc 2 "an unknown argument is no run" run_renew -- --recvoer
expect_rc 2 "--backup without a directory" run_renew -- --backup
expect_rc 2 "--restore without a directory" run_renew -- --restore
expect_rc 2 "the word staging is not a CA" run_renew server:staging
expect_rc 2 "a CA that looks like a flag" run_renew server:--evil
expect_rc 2 "a CA that is a file" run_renew server:file:///etc/passwd
expect_rc 2 "the real CA by its directory URL" run_renew vol:"$V" server:https://acme-v02.api.letsencrypt.org/directory
expect_out "with the word letsencrypt" "  the reason is said"
expect_rc 2 "the real CA by its directory URL, spelled in capitals with a dot" run_renew vol:"$V" server:HTTPS://ACME-V02.API.LETSENCRYPT.ORG./directory
expect_rc 1 "the staging CA of Let's Encrypt is a test CA, not refused as the real one" run_renew vol:"$V" server:https://acme-staging-v02.api.letsencrypt.org/directory dir:/var/lib/ctrlz-acme/production
expect_rc 2 "the live volume by the path of its files" run_renew vol:/var/lib/docker/volumes/ctrlz_caddy_data/_data
expect_out "not a path" "  the reason is said"
expect_rc 2 "a volume path for a backup" run_renew vol:/var/lib/docker/volumes/ctrlz_caddy_data/_data -- --backup /root/never-made

echo "== the production lego state and the live volume"
for d in /var/lib/ctrlz-acme/production /var/lib/ctrlz-acme/production/ /var/lib/ctrlz-acme/../ctrlz-acme/./production; do
  expect_rc 1 "a test CA is refused the production state ($d)" run_renew vol:"$V" server:$TESTCA dir:"$d"
  expect_out "must not use the production lego state" "  the reason is said"
done
expect_rc 1 "a scratch volume with the real CA is refused the production state" run_renew vol:"$V" dir:/var/lib/ctrlz-acme/production
expect_out "must not use the production lego state" "  the reason is said"
expect_rc 1 "a test CA on the live volume is refused" run_renew server:$TESTCA
expect_out "untrusted certificate on the live volume" "  the reason is said"

echo "== rearm_timer, with a stub for systemctl"
FN=$(sed -n '/^rearm_timer() {/,/^}/p' "$RENEW")
[ -n "$FN" ] || { bad "rearm_timer was not found in the script"; finish; exit 1; }
mkdir -p "$T/stub"
cat >"$T/stub/systemctl" <<'STUB'
#!/bin/sh
d=$(dirname "$0")
echo "$*" >>"$d/calls"
case "$1" in
  is-active) [ -e "$d/active" ] ;;
  is-enabled) [ -e "$d/enabled" ] ;;
  start) [ ! -e "$d/failstart" ] ;;
esac
STUB
chmod 755 "$T/stub/systemctl"
PATH="$T/stub:$PATH"
# rearm_case <label> <want rc> <want a start 0|1> <MODE> <LIVE> <SERVER> <REARM> [stub switches: active enabled failstart]
rearm_case() {
  local label want_rc want_start m l s r rc started sw
  label=$1; want_rc=$2; want_start=$3; m=$4; l=$5; s=$6; r=$7; shift 7
  rm -f "$T/stub/calls" "$T/stub/active" "$T/stub/enabled" "$T/stub/failstart"
  for sw in "$@"; do : >"$T/stub/$sw"; done
  (
    eval "$FN"
    log() { :; }; logerr() { :; }
    MODE=$m; LIVE=$l; SERVER=$s; REARM=$r
    rearm_timer
  ) 9>/dev/null 8>/dev/null
  rc=$?
  started=0; grep -q '^start --no-block ctrlz-acme-renew.timer' "$T/stub/calls" 2>/dev/null && started=1
  expect_same "$label: exit status" "$rc" "$want_rc"
  expect_same "$label: timer started" "$started" "$want_start"
}
rearm_case "a production run, timer off"             0 1 run     1 letsencrypt 1
rearm_case "a production run, timer on"              0 0 run     1 letsencrypt 1 active
rearm_case "a production run, the timer cannot start" 1 1 run    1 letsencrypt 1 failstart
rearm_case "a scratch volume never arms"             0 0 run     0 letsencrypt 1
rearm_case "a test CA never arms"                    0 0 run     1 $TESTCA 1
rearm_case "recover before the lock was won"         0 0 recover 1 letsencrypt 0 enabled
rearm_case "recover, timer disabled by the operator" 0 0 recover 1 letsencrypt 1
rearm_case "recover, timer enabled and off"          0 1 recover 1 letsencrypt 1 enabled
rearm_case "recover never fails over the timer"      0 1 recover 1 letsencrypt 1 enabled failstart
rearm_case "backup never arms (REARM is 0 outside a run and a recover)" 0 0 backup 1 letsencrypt 0 enabled

finish

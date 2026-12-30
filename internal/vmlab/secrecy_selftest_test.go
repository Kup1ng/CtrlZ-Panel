package vmlab

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func secrecyHealthyFacts(change func(f secFact, value string) []string) string {
	var b strings.Builder
	for i, f := range secrecyFacts() {
		values := []string{f.Want.good}
		if change != nil {
			values = change(f, f.Want.good)
		}
		for _, v := range values {
			fmt.Fprintf(&b, "%s\t1\t%s\t%s\t%d\n", f.Case, f.Fact, v, demoStart+int64(i))
		}
	}
	return b.String()
}

// secrecyHealthyLan is the table of the bridge of a good run of s as writeScenarioLab times its steps: the packets the
// script sends on purpose, in the order of lanProbes.
func secrecyHealthyLan(s scenario) string {
	var b strings.Builder
	for i, n := range s.Steps {
		if n != stepUp && n != stepDown {
			continue
		}
		at := float64(demoStart + int64(i)*100 + 5)
		for _, p := range [][2]string{{"10.77.0.11", "10.77.0.12"}, {"10.77.0.10", "10.77.0.11"}, {"10.77.0.11", "10.77.0.1"}, {"10.77.0.12", "10.77.0.1"}} {
			b.WriteString(strings.Replace(dropLine(at, p[0], p[1], "UDP", 9), "VMLAB-OUT", lanMark, 1))
		}
	}
	return b.String()
}

// TestSecrecyVerdictOfAGoodRunAndOfEachFact: a directory with every fact at a passing value and the four forbidden packets
// passes the whole judge; and each fact of the table, left out, read wrong or read twice, is red by its name. Catches: a
// row of the table whose rule accepts anything, and a fact the judge asks for in one case and reads in another.
func TestSecrecyVerdictOfAGoodRunAndOfEachFact(t *testing.T) {
	s := scenarios["secrecy"]
	dir := writeScenarioLab(t, s)
	for rel, text := range map[string]string{fileFacts: secrecyHealthyFacts(nil), fileLan: secrecyHealthyLan(s)} {
		if err := os.WriteFile(filepath.Join(dir, filepath.FromSlash(rel)), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if got := judgeDemo(dir, s); got != "" {
		t.Fatalf("a good run was refused:\n%s", got)
	}
	for _, f := range secrecyFacts() {
		if !f.Want.ok(f.Want.good) || f.Want.ok(f.Want.bad) {
			t.Errorf("%s/%s: the rule takes %q as %v and %q as %v", f.Case, f.Fact, f.Want.good, f.Want.ok(f.Want.good), f.Want.bad, f.Want.ok(f.Want.bad))
		}
		for name, values := range map[string][]string{"missing": nil, "wrong": {f.Want.bad}, "unread": {"unread"}, "twice": {f.Want.good, f.Want.good}} {
			text := secrecyHealthyFacts(func(g secFact, good string) []string {
				if g.Case == f.Case && g.Fact == f.Fact {
					return values
				}
				return []string{good}
			})
			got := judgeSecrecyFacts(text)
			if len(got) != 1 || !strings.Contains(got[0], f.Fact) {
				t.Errorf("%s/%s %s: the verdict was %q", f.Case, f.Fact, name, got)
			}
		}
	}
}

// TestSecrecyTableOfTheBridge: a packet between machines that is not one of the script's own, one of its own outside its
// step, and a table that logged nothing at one end are each red. Catches: a dead capture that passes, a judge that allows
// any packet to port 9, and one that lets a node talk to the host's resolver.
func TestSecrecyTableOfTheBridge(t *testing.T) {
	s := scenarios["secrecy"]
	roles, p := meta{"ADDR_panel": "10.77.0.10", "ADDR_node1": "10.77.0.11", "ADDR_node2": "10.77.0.12", "ADDR_client": "10.77.0.13"}.roleAddrs(s.roles())
	if len(p) != 0 {
		t.Fatal(p)
	}
	roles[netip.MustParseAddr("10.77.0.1")] = roleGateway
	var steps []stepRow
	for i, n := range s.Steps {
		at := demoStart + int64(i)*100
		steps = append(steps, stepRow{Name: n, Status: "ok", Start: at, End: at + 100})
	}
	good := secrecyHealthyLan(s)
	if got := judgeLan(good, steps, roles); len(got) != 0 {
		t.Fatalf("the script's own probes were refused: %v", got)
	}
	line := func(at float64, src, dst, proto string, port int) string {
		return strings.Replace(dropLine(at, src, dst, proto, port), "VMLAB-OUT", lanMark, 1)
	}
	mid := float64(demoStart + 900)
	lines := strings.SplitAfter(good, "\n")
	lines = lines[:len(lines)-1] // the last element is what follows the last newline
	without := func(i int) string { return strings.Join(slices.Delete(slices.Clone(lines), i, i+1), "") }
	for name, text := range map[string]string{
		"a node to the panel's https":      good + line(mid, "10.77.0.11", "10.77.0.10", "TCP", 443),
		"a node asks the host's resolver":  good + line(mid, "10.77.0.11", "10.77.0.1", "UDP", 53),
		"port 9 the other way":             good + line(mid, "10.77.0.12", "10.77.0.11", "UDP", 9),
		"a probe outside its step":         good + line(mid, "10.77.0.11", "10.77.0.12", "UDP", 9),
		"an unknown source":                good + line(mid, "10.77.0.99", "10.77.0.11", "UDP", 9),
		"a line that cannot be read":       good + "lab kernel: VMLAB-LAN IN=x\n",
		"nothing logged at all":            "",
		"nothing logged at the end":        strings.Join(lines[:len(lines)/2], ""),
		"nothing logged at the start":      strings.Join(lines[len(lines)/2:], ""),
		"the panel's probe is missing":     without(1),
		"node1's gateway probe is missing": without(2),
		"node2's gateway probe is missing": without(3),
	} {
		if got := judgeLan(text, steps, roles); len(got) == 0 {
			t.Errorf("%s passed", name)
		}
	}
}

// secrecyStubs stands in for the machines and the panel as a healthy lab answers, but for what it plants: node2 has a canary
// in its journal and in a compressed log, node1 has the second server half of the cookie in a log, and the panel and node1
// have secrets of theirs (a customer's session cookie, a password and a raw key of the stack, the node's private key) in
// their logs. Each machine has secret files of the product's shapes, and public values beside them that are planted too and
// must not count. The two scripts that run on a machine run here, over stubs of the commands they call.
const secrecyStubs = `set -Eeuo pipefail
SCENARIO=secrecy
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-secrecy.sh"
echo 1800000000 >"$WORK/clock"
now() { local t; t=$(( $(cat "$WORK/clock") + 9 )); echo "$t" >"$WORK/clock"; echo "$t"; }
sleep() { :; }
log() { printf 'log: %s\n' "$*" >&2; }
admin_relogin() { :; }
# As fault_customer and admin_session record them: what names an Endpoint and what opens the panel.
fault_tenant() {
  local i
  state_set fault_profile_1 p1
  for i in 1 2; do
    state_set "fault_host_$i" "rid$i-abcdefghij.zone.test"
    state_set "fault_path_$i" "/d/doh-token-of-endpoint-$i"
    secret_add "rid$i-abcdefghij.zone.test"; secret_add "rid$i-abcdefghij"; secret_add "doh-token-of-endpoint-$i"
    secret_add "claim-token-of-endpoint-$i"; secret_add "password-of-customer-$i"; secret_add "one-time-password-$i"
  done
  state_set admin_password the-admin-password; secret_add the-admin-password
  state_set totp_secret TOTPSEEDOFTHEADMIN; secret_add TOTPSEEDOFTHEADMIN
  # The session cookie of a login, as curl writes its jar and as api records it.
  printf '# Netscape HTTP Cookie File\n\n#HttpOnly_panel.lab.test\tFALSE\t/\tTRUE\t0\t__Host-ctrlz_session\tsession-cookie-of-customer-one\n' >"$WORK/tjar1"
  jar_secrets "$WORK/tjar1"
}
fault_drop() { local r=$1; shift; printf '%s\n' "$@" >"$WORK/drop_$r"; echo "drop $r" >>"$WORK/calls"; }
fault_force_back() { echo "force_back $1" >>"$WORK/calls"; }
fault_wait_zone() { echo "wait_zone $1 $2" >>"$WORK/calls"; }
fault_heal() { rm -f "$WORK/drop_$1"; }
fault_dropped() { echo yes; }
fault_field() { if [ "$(cat "$WORK/drop_$1" 2>/dev/null | grep -c .)" -ge 2 ]; then echo true; else echo false; fi; }
api_ok() { log "api $1 $2"; echo '{}'; }
jq() {
  case "$*" in
    *-cn*R*) cat >/dev/null; echo '{}'; return ;;
    *-cn*) echo '{}'; return ;;
  esac
  cat >/dev/null
  case "$*" in
    *one_time_password*) echo one-time-password ;;
    *analytics_level*) echo none ;;
    *items\[0\].id*) echo endpoint-1 ;;
    *sms_available*) echo false ;;
    # The notice is a security one: GET /notifications gives it in security_items, and only a filter that reads them sees it.
    *security_items*password_changed*) echo 1 ;;
    *password_changed*) echo 0 ;;
    *.token*) echo step-up-token-value ;;
  esac
}
sec_open_alerts() {
  if [ ! -e "$WORK/asked-alerts" ]; then : >"$WORK/asked-alerts"; return 0; fi
  printf 'cert_renew_failed\nupdate_failed\nupdate_failed\n'
}
sec_update_row() {
  case "$2" in
    .failures) echo 3 ;;
    .state) echo failing ;;
    *) if [ "$1" = certificate ]; then echo acme_unreachable; else echo fetch_failed; fi ;;
  esac
}
sec_psql() { case "$1" in SELECT*) echo 0 ;; esac; }
# The client machine as root: it runs the authority of the faults, which holds port 53 until root stops it.
cat >"$WORK/authority.sh" <<'STUBS'
AUTH=$WORK/m-client/authority
pgrep() { [ -e "$AUTH" ]; }
pkill() { rm -f "$AUTH"; }
sleep() { wait; }
setsid() {
  [ -e "$AUTH" ] && return 1 # the sockets are held: the new one cannot bind
  echo dead >"$AUTH"
  for i in {1..32}; do echo q; done # to the redirect of the call: dead.count
}
STUBS
mkdir -p "$WORK/m-client"
echo . >"$WORK/m-client/root.hints"
echo old >"$WORK/m-client/authority"
# The script that sets the mirror runs here, over the compose file the product ships.
vms() {
  local role=$1; shift
  if [ "$role" != panel ]; then
    local script; script=$(cat)
    case $script in
      *'faulttool authority'* | *dead.count*)
        [ "$1" != "$RD" ] || { shift; set -- "$WORK/m-client" "$@"; }
        { cat "$WORK/authority.sh"; printf '%s\n' "$script"; } | bash -s -- "$@" ;;
      *vmlab_probe*)
        { cat <<'STUBS'
nft() {
  case "$1" in
    -f) cat >/dev/null ;;
    list)
      printf 'table inet vmlab_probe {\n  set %s {\n    type ipv4_addr . inet_service\n    flags dynamic\n    elements = { ' "$5"
      for i in {40000..40059}; do printf '10.77.0.10 . %s,\n      ' "$i"; done
      printf '10.77.0.12 . 39999 }\n  }\n}\n' ;;
  esac
}
STUBS
          printf '%s\n' "$script"; } | bash -s -- "$@" ;;
    esac
    return
  fi
  local d="$WORK/m-panel"
  mkdir -p "$d/log"
  cp "$LABDIR/../../deploy/compose/docker-compose.yml" "$d/compose.yml"
  { cat <<'STUBS'
docker() {
  case "$1 $2 ${3-}" in
    'ps '*) echo w1 ;;
    'inspect -f '*config_files*) echo compose.yml ;;
    'inspect -f '*environment_file*) echo ;;
    'inspect -f '*working_dir*) echo "$D" ;;
    'inspect -f '*) sed -n 's/^ *CTRLZ_RELEASE_MIRROR: */CTRLZ_RELEASE_MIRROR=/p' compose.yml ;;
    'logs '*) echo 'the old worker line' ;;
    compose*) : ;;
  esac
}
STUBS
    cat; } | D="$d" VMLAB_VARLOG="$d/log" bash -s -- "$@"
}

cat >"$WORK/remote.sh" <<'STUBS'
sleep() { :; }
logger() { shift 2; echo "MESSAGE=$*" >>"$VMLAB_RUN/journal"; }
journalctl() {
  case "$*" in
    *export*) cat "$VMLAB_RUN/journal" ;;
    *' -u '* | -u*) echo 'x.service: Main process exited, code=exited, status=2/INVALIDARGUMENT' ;;
  esac
}
dmesg() { echo '[0.0] boot'; cat "$VMLAB_RUN/kmsg" "$VMLAB_RUN/dmesg-more" 2>/dev/null || true; }
docker() {
  case "$1" in
    ps) for s in caddy api admin worker hub postgres caddy-init migrate migrate-analytics web-panel web-admin clickhouse valkey-api valkey-admin; do
      echo "id-$s $s"
    done ;;
    logs) echo started; [ "$2" != id-api ] || cat "$VMLAB_RUN/api-log" 2>/dev/null || true ;;
  esac
}
kill() { : >"$VMLAB_RUN/killed"; }
systemctl() {
  case "$1" in
    list-units) echo 'ctrlz-xray@a.service loaded active running' ;;
    is-active) return 0 ;;
    show)
      case "$5" in ctrlz-xray@*) echo "$5" >>"$VMLAB_RUN/xray-units" ;; esac
      case "$3" in
        LimitCORE) echo 0 ;;
        *) if [ -e "$VMLAB_RUN/killed" ]; then rm -f "$VMLAB_RUN/killed"; echo 100 >"$VMLAB_RUN/was"; echo 100; elif [ -e "$VMLAB_RUN/was" ]; then rm -f "$VMLAB_RUN/was"; echo 200; else echo 100; fi ;;
      esac ;;
  esac
}
STUBS

pem() { printf -- '-----BEGIN %s-----\n%s\n-----END %s-----\n' "$1" "$2" "$1"; }
# The secret files of a machine: of the panel 17 passwords, a key file of the ring, a PEM key and a raw key, the catalog
# key's copy for the backup, and public values beside them; of a node its key, its certificate and the root.
secret_files() { # ROLE ROOT
  local s="$2/srv/ctrlz/secrets" i
  if [ "$1" != panel ]; then
    mkdir -p "$2/var/lib/ctrlz/keys"
    pem 'PRIVATE KEY' "MC4CAQAwBQYDK2VwBCIEIprivateKeyBodyOf$1" >"$2/var/lib/ctrlz/keys/node.key"
    pem CERTIFICATE "MIIBpublicCertificateBodyOf$1aaaaaaaa" >"$2/var/lib/ctrlz/keys/node.crt"
    echo '{"root_version":"1","public":"thePublicRootOfTheFleet"}' >"$2/var/lib/ctrlz/keys/root.json"
    return
  fi
  mkdir -p "$s" "$2/etc/ctrlz/backup" "$2/etc/ctrlz/trust"
  local nts="$2/etc/chrony/ctrlz-nts" caddy="$2/var/lib/docker/volumes/ctrlz_caddy_data/_data/caddy/pki/authorities/local"
  mkdir -p "$nts" "$caddy"
  pem 'PRIVATE KEY' MIGHAgEAMBMGByqGSM49privateKeyBodyOfTheNts >"$nts/nts.key"
  pem CERTIFICATE MIIBpublicCertificateBodyOfTheNtsLeaf0 >"$nts/nts.crt"
  pem 'EC PRIVATE KEY' MHcCAQEEIprivateKeyBodyOfTheCaddyRoot00 >"$caddy/root.key"
  pem CERTIFICATE MIIBpublicCertificateBodyOfCaddyRoot00 >"$caddy/root.crt"
  for i in $(seq 1 17); do printf 'stackPasswordNumber%02dAAAAAAAAAAAAAAAAAAAAAAAAAAA' "$i" >"$s/password_$i"; done
  printf '# ctrlz keyring domain=user_totp\n1 ringKeyOfTheUserTotpDomain0123456789abcdef\n' >"$s/kek_user_totp"
  pem 'PRIVATE KEY' MC4CAQAwBQYDK2VwBCIEIprivateKeyBodyOfThePolicy >"$s/policy_key"
  pem 'PUBLIC KEY' MCowBQYDK2VwAyEApublicKeyBodyOfThePolicyKey >"$s/policy_key_pub"
  printf '1 publicHalfOfTheInviteSigningKey0000000000\n' >"$s/pub_invite_sign"
  printf '\001\002\003\004\005\006\007\010\011\012\013\014\015\016\017\020\200\201\202\203\204\205\206\207\210\211\212\213\214\215\216\217' >"$s/block_root_key"
  : >"$s/egress_proxy"
  printf 'ctrlz-catalog-key1 seedOfTheBackupCatalogKeyOfThisHost01234567=\n' >"$2/etc/ctrlz/backup/sign.key"
}

# The stubbed systemctl reads 100 before the kill and, after one more reading of 100, 200.
remote() { # ROLE, the script on stdin
  local d="$WORK/m-$1" s1
  mkdir -p "$d/run" "$d/log"
  secret_files "$1" "$d/fs"
  [ -e "$d/run/journal" ] || echo 'MESSAGE=boot' >"$d/run/journal"
  echo 'service started' >"$d/log/syslog"
  if [ "$1" = node2 ]; then
    s1=$(state_get sec_src1)
    echo "MESSAGE=query from $s1 for $(state_get sec_b).vmlab-faults.com" >>"$d/run/journal"
    { printf '%s' "$(state_get sec_f)" | sec_hex; echo; } | gzip >"$d/log/syslog.2.gz"
  fi
  case $1 in
    node1)
      echo "address ${s1:-11.77.0.1}0 is another one" >>"$d/log/syslog"
      echo 'cookie 00112233445566778899aabbccddeeff' >>"$d/log/syslog"
      echo 'MESSAGE=key MC4CAQAwBQYDK2VwBCIEIprivateKeyBodyOfnode1' >>"$d/run/journal" ;;
    node2)
      printf '%s\n' MIIBpublicCertificateBodyOfnode2aaaaaaaa thePublicRootOfTheFleet >"$d/run/dmesg-more" ;;
    panel)
      # A claim link token in the log of a panel container.
      echo "GET /s/claim-token-of-endpoint-2 failed" >"$d/run/api-log"
      # The keys of the NTS leaf and of Caddy's CA, as an error that wraps their PEM would print them.
      printf '%s\n' 'tls: MIGHAgEAMBMGByqGSM49privateKeyBodyOfTheNts' 'tls: MHcCAQEEIprivateKeyBodyOfTheCaddyRoot00' >>"$d/run/api-log"
      echo 'Cookie: __Host-ctrlz_session=session-cookie-of-customer-one' >>"$d/log/syslog"
      echo 'MESSAGE=dsn postgres://worker:stackPasswordNumber07AAAAAAAAAAAAAAAAAAAAAAAAAAA@postgres/ctrlz' >>"$d/run/journal"
      echo 'MESSAGE=key seedOfTheBackupCatalogKeyOfThisHost01234567=' >>"$d/run/journal"
      printf '%s\n' 'key 0102030405060708090a0b0c0d0e0f10808182838485868788898a8b8c8d8e8f' \
        MCowBQYDK2VwAyEApublicKeyBodyOfThePolicyKey publicHalfOfTheInviteSigningKey0000000000 \
        MIIBpublicCertificateBodyOfTheNtsLeaf0 MIIBpublicCertificateBodyOfCaddyRoot00 \
        'level=info domain=user_totp format=ctrlz-catalog-key1' >"$d/run/dmesg-more" ;;
  esac
  # The manager runs slot b while slot a drains: both units are up.
  printf '{"slot":"b","version":"v26.11.9","drain":{"slot":"a"}}' >"$d/run/xray-state.json"
  { cat "$WORK/remote.sh"; cat; } | VMLAB_XRAY_STATE="$d/run/xray-state.json" VMLAB_FSROOT="$d/fs" VMLAB_TMP="$d/run" VMLAB_KMSG="$d/run/kmsg" VMLAB_RUN="$d/run" VMLAB_VARLOG="$d/log" VMLAB_PLANT="$d/run" VMLAB_ROOTS="$d/run" VMLAB_DUMPDIRS="$d/run/coredump" bash
}

vm() {
  local role=$1
  shift
  case "$*" in
    'sudo -n bash -s') remote "$role" ;;
    *zone-ca.pem*) echo CERTIFICATE ;;
    *'faulttool clients --once'*)
      local plan rows
      plan=$(cat)
      rows=$(grep -o '"client":"[^"]*","question":"[^"]*","proto":"[^"]*","server":"[^"]*"' <<<"$plan" | awk -F'"' '{ print $4, $8, $12, $16 }')
      while read -r c q p s; do
        case $c-$q in
          unid-*) o=REFUSED a=- ;;
          *-answered) o=NOERROR a=11.78.0.1 ;;
          *-blocked) o=NOERROR a=0.0.0.0 ;;
          *-other) o=NXDOMAIN a=- ;;
          *-redirected) o=NOERROR a=10.77.0.211 ;;
          *-maxsent) if [ "$(cat "$WORK/m-client/authority")" = dead ]; then o=SERVFAIL a=-; else o=NOERROR a=11.78.0.1; fi ;;
          *) o=SERVFAIL a=- ;;
        esac
        printf '1800000000.000\t%s\t%s\t%s\t%s\t%s\t%s\t1\n' "$c" "$p" "$s" "$q" "$o" "$a"
      done <<<"$rows"
      case $plan in *'"cookie":""'*) ;; *) printf '#cookie\tffeeddccbbaa99887766554433221100\n#cookie\t00112233445566778899aabbccddeeff\n' ;; esac
      ;;
    *'faulttool reach'*)
      local ask
      ask=$(cat)
      case $ask in
        *:9444*) echo closed ;;
        *) if [ -e "$WORK/drop_node2" ]; then echo closed; else echo served; fi ;;
      esac
      ;;
    *ratelimit_list*) echo 1 ;;
    *grants-stats*) printf 'fwd_queued 0\nrefused_revoked 0\n' ;;
    # A product that logged a canary: the lab's own copy of its journal must not carry it on.
    *'journalctl -u ctrlz-dns'*) printf 'a plain journal line\nquery for %s\n' "$(state_get sec_b)" ;;
    *burst.json*'faulttool burst'*) cat >"$WORK/burst.json" ;;
    *'ip route replace'*) echo "$role $*" >>"$WORK/routes" ;;
    *'client-tools.py query plain 11.78.1.1 '*)
      if [ "$(cat "$WORK/m-client/authority")" = dead ]; then printf 'REFUSED\t-\n'; else printf 'FAIL\t-\n'; fi ;;
    *burst.out*) printf 'sent 7200\nNOERROR 4000\nSERVFAIL 3000\nREFUSED 0\nTC 0\nother 0\n' ;;
    *dead.count*) echo 'grep: dead.count: Permission denied' >&2 ;; # root made it
    *) : ;;
  esac
}

run_step tenant soft step_sec_tenant
run_step canary-traffic soft step_sec_canary
run_step unbound-limits soft step_sec_limits
run_step peernode soft step_sec_peernode
run_step alerts soft step_sec_alerts
run_step probes soft step_sec_probes
run_step segv soft step_sec_segv
run_step search soft step_sec_search
# The patterns of two cookie halves with the bytes that a careless conversion loses.
( state_get() { case $1 in sec_cookie) echo 00ff0a5c2541423f ;; sec_server) echo 5c305c7825000a0dfffe0001 ;; *) echo 0123456789abcdef ;; esac; }; sec_cookies >"$WORK/cookies.out" )
`

// TestSecrecyStepsWriteWhatTheTableReads runs the step functions of the scenario over stubbed machines. Every fact of the
// table is written under its name with a value that passes, except where the stubs planted something: the search must find
// a canary name and address in node2's journal, the hex of another name in a compressed log of node2 and a claim token in
// a log of a panel container. No file of the log
// directory holds a canary. Catches: a fact the script names otherwise than the judge, a row of the clients read by the
// wrong column, a search that skips compressed logs or matches nothing, a search for the first server half of the cookie only, one
// that leaves out the session cookies or the machine's own secret files, one that takes a public key or a certificate for a
// secret, and a canary written into the evidence.
func TestSecrecyStepsWriteWhatTheTableReads(t *testing.T) {
	_, work, outDir := runBash(t, secrecyStubs)
	read := func(dir, rel string) string {
		b, _ := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		return string(b)
	}
	for _, r := range tsvRows(read(outDir, fileSteps)) {
		if len(r) < 2 || r[1] != "ok" {
			t.Errorf("the step %s ended %s:\n%s", r[0], r[1], read(outDir, "steps/"+r[0]+".log"))
		}
	}
	got := judgeSecrecyFacts(read(outDir, fileFacts))
	planted := []string{"node2-journal-names ", "node2-journal-addrs ", "node2-files-names ", "panel-containers-secrets ",
		"node1-files-cookie ", "panel-files-secrets ", "panel-journal-secrets ", "panel-kernel-secrets ", "node1-journal-secrets "}
	for _, line := range got {
		found := false
		for i, p := range planted {
			if p != "" && strings.Contains(line, p) {
				planted[i], found = "", true
				break
			}
		}
		if !found {
			t.Errorf("not from the planted canaries: %s", line)
		}
	}
	for _, p := range planted {
		if p != "" {
			t.Errorf("the planted canary behind %s was not found", p)
		}
	}
	// The panel's kernel log holds the raw key once, beside two public values and two headers of key files that no search may
	// count. Its journal holds a password and the backup's key, which is no PEM file.
	facts, _ := parseFacts(read(outDir, fileFacts))
	// Its container log holds the claim token, the NTS key and Caddy's: without the NTS directory or Caddy's volume in the
	// search the count is lower.
	for name, want := range map[string]string{"panel-kernel-secrets": "1", "panel-journal-secrets": "2", "panel-containers-secrets": "3"} {
		if rs := facts[evidenceKey{"search", 1}][name]; len(rs) != 1 || rs[0].Value != want {
			t.Errorf("%s was read as %v, want %s", name, rs, want)
		}
	}
	// The search asks for each half of the cookie as hex and as the base64 of its bytes.
	var patterns []string
	for _, h := range []string{"00ff0a5c2541423f", "5c305c7825000a0dfffe0001", "0123456789abcdef"} {
		raw, err := hex.DecodeString(h)
		if err != nil {
			t.Fatal(err)
		}
		patterns = append(patterns, h, base64.StdEncoding.EncodeToString(raw))
	}
	if got := strings.Fields(read(work, "cookies.out")); !slices.Equal(got, patterns) {
		t.Errorf("the patterns of the cookie are %v, want %v", got, patterns)
	}
	// The process of the manager's slot is the one that is crashed: the draining one would not come back.
	if got := read(work, "m-node2/run/xray-units"); !strings.Contains(got, "ctrlz-xray@b") || strings.Contains(got, "ctrlz-xray@a") {
		t.Errorf("segv worked on %q, want the slot b of the manager's state", got)
	}
	checkProbesBeginAdvertised(t, readCalls(work))
	// What tells the causes of a wrong peer reading apart is in the step's log, the canary's line left out (the walk below).
	peer := read(outDir, "steps/peernode.log")
	for _, want := range []string{"node1 answers the redirected name with a PROXY_IP", "refused_revoked 0", "a plain journal line"} {
		if !strings.Contains(peer, want) {
			t.Errorf("the log of peernode lacks %q:\n%s", want, peer)
		}
	}
	checkBurst(t, read(work, "burst.json"), read(work, "routes"))
	// The log of the worker that was replaced is where the search reads.
	if got := read(work, "m-panel/log/vmlab-worker-before.log"); !strings.Contains(got, "the old worker line") {
		t.Errorf("the log of the replaced worker was not kept: %q", got)
	}
	var canaries []string
	for _, k := range []string{"sec_a", "sec_b", "sec_f", "sec_r", "sec_s", "sec_u", "sec_d", "sec_cookie", "sec_server", "sec_server2"} {
		vs := strings.Fields(read(work, "state/"+k))
		if len(vs) == 0 || slices.ContainsFunc(vs, func(v string) bool { return len(v) < 16 }) {
			t.Fatalf("the canary %s was not made", k)
		}
		canaries = append(canaries, vs...)
	}
	_ = filepath.WalkDir(outDir, func(path string, e os.DirEntry, err error) error {
		if err != nil || e.IsDir() {
			return err
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, c := range canaries {
			if strings.Contains(string(b), c) {
				t.Errorf("a canary is in %s", path)
			}
		}
		return nil
	})
}

// Catches: a wait that asks a name from the source a judged fact asks it from. The judged query is then no longer the first of
// its pair, and `served` passes on a Grant that node1 lost and offered again.
func TestSecrecyPeerWaitAsksNoJudgedPair(t *testing.T) {
	_, work, _ := runBash(t, `set -Eeuo pipefail
SCENARIO=secrecy
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-secrecy.sh"
state_set sec_r redirected-one
state_set sec_s redirected-two
state_set sec_src1 src1
state_set sec_src2 src2
state_set sec_src3 src3
sleep() { :; }
sec_doh() { echo "$1 $2" >>"$WORK/calls"; echo "NOERROR/${PROXY_IP[node1]}"; }
sec_reach() { echo served; }
sec_fact() { :; }
sec_peer_state() { :; }
out_redact() { cat; }
fault_drop() { :; }
fault_dropped() { echo yes; }
fault_heal() { :; }
step_sec_peernode
`)
	one, two := "redirected-one.vmlab-faults.com ", "redirected-two.vmlab-faults.com "
	// The wait first, then `asked`, `asked-cut` and `asked-healed`.
	want := []string{one + "src3", one + "src1", two + "src2", two + "src3"}
	if got := readCalls(work); !slices.Equal(got, want) {
		t.Errorf("node1 was asked %q, want %q", got, want)
	}
}

// TestSecrecySearchSaysWhatItCouldNotRead: a source that cannot be read whole is `unread`, a log file that cannot be read
// is counted, and no count over a cut copy reads as clean. Catches: the errors of a copy thrown away, so that a full disk or
// a failing command leaves a search of half a log that reads 0.
func TestSecrecySearchSaysWhatItCouldNotRead(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
SCENARIO=secrecy
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/steps-secrecy.sh"
d=$WORK/m
mkdir -p "$d/run" "$d/log" "$d/fs/keys"
echo fine >"$d/log/syslog"
echo gone >"$d/log/broken.log"
printf -- '-----BEGIN PRIVATE KEY-----\nbodyOfTheKeyOfTheMachine\n-----END PRIVATE KEY-----\n' >"$d/fs/keys/node.key"
cat >"$d/stubs" <<'STUBS'
sleep() { :; }
logger() { :; }
journalctl() { case "$*" in *export*) echo MESSAGE=half; return 1 ;; esac; }
dmesg() { echo '[0.0] half'; return 1; }
cat() { case "$*" in *broken.log) return 1 ;; esac; command cat "$@"; }
docker() {
  case "$1" in
    ps) printf 'id-api api\nid-hub hub\n' ;;
    logs) echo started; [ "$2" != id-hub ] ;;
  esac
}
STUBS
sec_search_script ctl name addr cookie secret /keys "" |
  { command cat "$d/stubs"; command cat; } |
  VMLAB_FSROOT="$d/fs" VMLAB_TMP="$d/run" VMLAB_KMSG="$d/run/kmsg" VMLAB_RUN="$d/run" VMLAB_VARLOG="$d/log" bash
`)
	rows := map[string]string{}
	for _, r := range tsvRows(out) {
		if len(r) > 1 {
			if r[0] == "service" {
				rows["service "+r[1]] = strings.Join(r[2:], " ")
				continue
			}
			rows[r[0]] = strings.Join(r[1:], " ")
		}
	}
	const gone = "unread unread unread unread unread unread"
	for name, want := range map[string]string{
		"journal": gone, "kernel": gone, "containers": gone, "service api": "1", "service hub": "unread", "filesfailed": "1", "secretfiles": "1",
	} {
		if rows[name] != want {
			t.Errorf("%s was read as %q, want %q:\n%s", name, rows[name], want, out)
		}
	}
	// The other files of /var/log were still searched.
	if f := strings.Fields(rows["files"]); len(f) != 6 || f[0] == "unread" || f[5] != "1" {
		t.Errorf("the files were read as %q:\n%s", rows["files"], out)
	}
}

// checkProbesBeginAdvertised: the cuts of each node follow a time at which both nodes are advertised again. Catches: the cuts of
// node2 begun while the hub still has node1 withdrawn by the cuts before them.
func checkProbesBeginAdvertised(t *testing.T, calls []string) {
	t.Helper()
	ready := []string{"force_back node1", "force_back node2", "wait_zone node1 node1", "wait_zone node2 node1"}
	last := ""
	looked := 0
	for i, c := range calls {
		node, drop := strings.CutPrefix(c, "drop ")
		if !drop || node == last {
			continue
		}
		last = node
		// The step before the probes cuts node2 alone for the link, so the first of the probes' own drops is node1's.
		if node == "node2" && looked == 0 {
			continue
		}
		looked++
		if i < len(ready) || !slices.Equal(calls[i-len(ready):i], ready) {
			t.Errorf("the cuts of %s began after %q, want %q", node, calls[max(0, i-len(ready)):i], ready)
		}
	}
	if looked != 2 {
		t.Errorf("the probes cut %d nodes, want 2: %q", looked, calls)
	}
}

// checkBurst: the burst of `unbound-limits` admits more than the free Unbound accepts. The node lets one /24 have at most a
// tenth of free_qps = 2000 (internal/dns/freelimit of the Node) and Unbound refuses above 200 a second (RateLimitFree), so
// the sources have to be in two /24 or more, and each network needs a route back from the nodes. Catches: every source in
// one /24, which never passes Unbound's limit, and a second network whose replies leave for the host.
func checkBurst(t *testing.T, plan, routes string) {
	t.Helper()
	var p struct {
		Sources []string `json:"sources"`
		Rate    int      `json:"rate"`
	}
	if err := json.Unmarshal([]byte(plan), &p); err != nil || len(p.Sources) == 0 {
		t.Fatalf("the plan of the burst cannot be read: %v", err)
	}
	const share, unbound = 200, 200
	per := map[netip.Prefix]int{}
	for _, src := range p.Sources {
		a, err := netip.ParseAddr(src)
		if err != nil {
			t.Fatal(err)
		}
		n, _ := a.Prefix(24)
		per[n] += p.Rate
	}
	admitted := 0
	for n, rate := range per {
		admitted += min(rate, share)
		if n != netip.MustParsePrefix("11.77.0.0/24") && !strings.Contains(routes, "node1 sudo ip route replace "+n.String()+" via ") {
			t.Errorf("node1 has no route back to %s:\n%s", n, routes)
		}
	}
	if admitted < unbound*3/2 {
		t.Errorf("the node admits %d queries a second of the burst from %v, and Unbound limits above %d", admitted, per, unbound)
	}
}

// TestWhatRootRunsIsStoppedAndReadAsRoot: a process a step starts through `vms` runs as root, and a file it makes is
// root's. A plain `vm` runs as the login user, whose pkill gets EPERM and whose read of a 0600 file fails, and both are
// hidden by `|| true`. Catches: stopping the lab's authority, or reading its count, through `vm`.
func TestWhatRootRunsIsStoppedAndReadAsRoot(t *testing.T) {
	files, err := filepath.Glob(filepath.Join(scriptDir(t), "*.sh"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no script of the lab: %v", err)
	}
	reTool := regexp.MustCompile(`(?:^|[ /])(faulttool [a-z]+)`)
	reMade := regexp.MustCompile(`\s>([A-Za-z0-9._-]+)`) // what a started process writes its standard output to
	reHere := regexp.MustCompile(`<<-?'?([A-Za-z_]+)'?`)
	procs, made := map[string]bool{}, map[string]bool{}
	var plain []string // every line that runs as the login user
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.ReplaceAll(strings.ReplaceAll(string(b), "\r\n", "\n"), "\\\n", " "), "\n")
		for i := 0; i < len(lines); i++ {
			l := strings.TrimSpace(lines[i])
			switch {
			case strings.HasPrefix(l, "#"):
			case strings.HasPrefix(l, "vms ") && reHere.MatchString(l):
				end := reHere.FindStringSubmatch(l)[1]
				for i++; i < len(lines) && lines[i] != end; i++ {
					if m := reTool.FindStringSubmatch(lines[i]); m != nil && strings.Contains(lines[i], "setsid") {
						procs[m[1]] = true
						if out := reMade.FindStringSubmatch(lines[i]); out != nil {
							made[out[1]] = true
						}
					}
				}
			case regexp.MustCompile(`(^|[^a-z_])vm [a-z"$]`).MatchString(l):
				plain = append(plain, filepath.Base(f)+": "+l)
			}
		}
	}
	if !procs["faulttool authority"] || !made["dead.count"] {
		t.Fatalf("the scan no longer sees what root starts and makes: %v %v", procs, made)
	}
	for _, l := range plain {
		for p := range procs {
			if strings.Contains(l, "pkill") && strings.Contains(strings.ReplaceAll(l, "[f]", "f"), p) {
				t.Errorf("root started %q, and the login user cannot stop it: %s", p, l)
			}
		}
		for name := range made {
			if strings.Contains(l, name) {
				t.Errorf("root made %s, and the login user cannot read it: %s", name, l)
			}
		}
	}
}

// TestSecrecySearchCoversTheStack: the judge asks for the log of every service `compose up` starts on the panel. Catches: a
// service added to the stack whose log no run would read.
func TestSecrecySearchCoversTheStack(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(scriptDir(t), "..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Services map[string]struct {
			Profiles []string `yaml:"profiles"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	var want []string
	for name, s := range doc.Services {
		if len(s.Profiles) == 0 {
			want = append(want, name)
		}
	}
	slices.Sort(want)
	if got := slices.Sorted(maps.Keys(secServices())); len(want) == 0 || !slices.Equal(got, want) {
		t.Errorf("the judge reads the logs of %v, and the stack is %v", got, want)
	}
}

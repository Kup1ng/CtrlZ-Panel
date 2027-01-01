package vmlab

// The shell of the scenario `adopt` that looks at the owner's users and nodes (adoptnodes.sh and the verbs of adopt-guest.sh
// for them), over stubs. What the machines answer is the lab's own run; here the script's own words are held.

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The closed window, the round of DNS questions that proves the nodes serve, and the secret of the window: each can say no.
// Catches: a window measured between the first and the last good answer only, a round with a wrong or a missing answer taken
// as healthy, and a release secret that is called listed when it is not on the list.
func TestAdoptScriptReadings(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
printf '1\told\n2\tnone\n9\tnone\n12\tnew\n13\tnew\n' >"$WORK/p"
echo "closed=$(adopt_closed "$WORK/p")"
printf '5\tnone\n30\tnew\n31\tnone\n' >"$WORK/p"
echo "ends=$(adopt_closed "$WORK/p")"
round() { local n p k a; for n in node1 node2; do for p in plain dot doh; do for k in blk ok; do a=$1; [ "$k" = blk ] && a=0.0.0.0; printf '1\t%s\t%s\t%s\tx\tNOERROR\t%s\n' "$n" "$p" "$k" "$a"; done; done; done; }
round 11.78.0.1 | adopt_dns_right && echo right=yes || echo right=no
round 10.0.0.1 | adopt_dns_right && echo wrong=yes || echo wrong=no
round 11.78.0.1 | head -n 11 | adopt_dns_right && echo short=yes || echo short=no
adopt_fact() { echo "fact $1=$2"; }
printf 'an-old-secret-value\n' >"$WORK/secrets.list"
vm() { echo the-secret-of-the-window; }
adopt_release_secret
echo the-secret-of-the-window >>"$WORK/secrets.list"
adopt_release_secret
vm() { return 1; }
adopt_release_secret
`)
	out = strings.ReplaceAll(out, "\r", "")
	want := "closed=11\nends=25\nright=yes\nwrong=no\nshort=no\nfact release_secret=missing\nfact release_secret=listed\nfact release_secret=missing"
	if got := strings.TrimSpace(out); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// A wait for the nodes that ends in nothing says which streams are wrong, early and again at its end, and keeps the round and
// what the machines say, without a line that holds a secret. Catches: a give-up that leaves no trace, no early word to tell a
// slow node from a broken one, a line of a journal with a secret written to the logs, and a wait that gives up as a success.
func TestAdoptScriptKeepsWhatAWaitSaw(t *testing.T) {
	out, _, outDir := runBash(t, adoptSource+`
RD="$WORK"
printf 'the-secret-host\n' >"$WORK/secrets.list"
echo 1000 >"$WORK/t"
now() { local t; t=$(($(cat "$WORK/t") + 25)); echo "$t" >"$WORK/t"; echo "$t"; }
sleep() { :; }
vm() {
  case $2 in
    *"adoptdns --case warm"*)
      printf '1\tnode1\tplain\tblk\tx\tNOERROR\t0.0.0.0\n1\tnode2\tdot\tok\ty\tSERVFAIL\t-\n'
      echo 'the class of a lost answer' >&2 ;;
    *"faulttool addrs"*) printf '198.51.100.1\n2001:db8::1\n' ;;
    *"bash -s"*) cat >/dev/null; printf 'journal line of %s\nasked of the-secret-host\n' "$1" ;;
    *) echo 'the authority answers' ;;
  esac
}
never() { return 1; }
adopt_dns_wait 200 never && echo accepted=yes || echo accepted=no
`)
	for want, times := range map[string]int{
		"accepted=no": 1, "after a minute not every question is answered right": 1, "wrong: node2 dot ok answered SERVFAIL -": 2,
		"2 rows, 1 wrong": 2, "wrong: node1": 0, "the class of a lost answer": 2, "the-secret-host": 0,
	} {
		if got := strings.Count(out, want); got != times {
			t.Errorf("%q is said %d times, want %d:\n%s", want, got, times, out)
		}
	}
	for file, want := range map[string]string{
		"dns-wait.tsv": "SERVFAIL", "dns-wait-lost.txt": "the class of a lost answer", "authority.txt": "the authority answers",
		"units-node1.txt": "journal line of node1", "node-node1.txt": "journal line of node1", "node-node2.txt": "journal line of node2",
	} {
		b, err := os.ReadFile(filepath.Join(outDir, "adopt", "install-nodes", file))
		if err != nil || !strings.Contains(string(b), want) || strings.Contains(string(b), "the-secret-host") {
			t.Errorf("%s holds %q (%v), want %q and no secret", file, b, err, want)
		}
	}
}

// A run with free addresses starts as the live servers stand: the old firewall names the free addresses and lets the hub's
// container reach them, both nodes are freed by the hub's role check, free DNS is on, and only then is the customer made.
// Catches: a node left held, whose plain DNS answers REFUSED to every customer for the rest of the run; free DNS switched on
// over a held node; the addresses added to one table of the two or to another set; and any of it done in a run without free
// addresses.
func TestAdoptScriptStartsFreeNodesAsTheLiveOnes(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
RD="$WORK"; REL="$WORK"; ADOPT_PACK="$WORK/pack"
put_guest() { :; }; vm_put() { :; }; vms() { cat >/dev/null; }; tar() { :; }; adopt_secrets() { :; }
vm() { case $2 in *values*) cat >"$WORK/values" ;; *) cat >/dev/null ;; esac; }
ag() { echo "guest $2 ${3-} ${4-}" >>"$WORK/calls"; [ "$2" != old-layout ] || return "$(cat "$WORK/layout")"; }
for free in 0 1; do
  SC_FREE=$free; : >"$WORK/calls"; echo 0 >"$WORK/layout"
  adopt_old_layout
  echo "free=$free admit=$(grep -c "admit-free ${FREE_IP[node1]} ${FREE_IP[node2]}" "$WORK/calls" || true)" \
    "named=$(grep -cE "^NODE[12]_FREE4=(${FREE_IP[node1]}|${FREE_IP[node2]})$" "$WORK/values" || true)"
done
echo 3 >"$WORK/layout"; : >"$WORK/calls"
adopt_old_layout || echo "layout-failed=$? admit=$(grep -c admit-free "$WORK/calls" || true)"

admin_fresh() { :; }
wait_published() { echo ok; }
api_ok() { echo "$*" >>"$WORK/calls"; }
fault_wait_field() { echo "wait $1 $2 $3" >>"$WORK/calls"; [ "$1" != "$held" ]; }
vm() { echo 'a counted drop of the hub'; }
for case in 0:none 1:none 1:node1 1:node2; do
  SC_FREE=${case%:*}; held=${case#*:}; : >"$WORK/calls"
  if adopt_free_live; then r=done; else r=stopped; fi
  echo "case=$case $r $(tr '\n' ';' <"$WORK/calls")"
done
echo "kept=$(cat "$OUT/adopt/install-nodes/panel-forward.txt")"

: >"$WORK/calls"
ag() { :; }; adopt_node_bundle() { :; }; adopt_release_build() { :; }; adopt_admin() { :; }; adopt_domain() { :; }
adopt_import_node() { :; }; adopt_dns_config() { :; }
for s in adopt_enrol step_fault_authority adopt_free_live adopt_customer; do eval "$s() { echo $s >>\"\$WORK/calls\"; }"; done
step_old_nodes
echo "order=$(tr '\n' ' ' <"$WORK/calls")"

export ADOPT_GUEST_SOURCE=yes
(
  . "$LABDIR/adopt-guest.sh"
  sed -e 's/%%NODE1_MAIN4%%/10.0.0.1/g' -e 's/%%NODE2_MAIN4%%/10.0.0.2/g' "$LABDIR/../adoptlab/old-host/firewall.nft" >"$WORK/fw"
  cp "$WORK/fw" "$WORK/fw.before"
  free_targets "$WORK/fw" 10.0.0.21 10.0.0.22
  echo "targets=$(sed -n '/set hub_targets4 {/,/}/p' "$WORK/fw" | grep -c 'elements = { 10.0.0.1, 10.0.0.2, 10.0.0.21, 10.0.0.22 }' || true)"
  echo "changed=$(diff "$WORK/fw.before" "$WORK/fw" | grep -c '^>' || true)"
  sed 's/set hub_targets4/set other_targets4/' "$WORK/fw.before" >"$WORK/fw"
  free_targets "$WORK/fw" 10.0.0.21 10.0.0.22 && echo renamed=accepted || echo renamed=refused
)
`)
	for _, want := range []string{
		"free=0 admit=0 named=0", "free=1 admit=1 named=2", "layout-failed=3 admit=0",
		"case=0:none done \n",
		"case=1:none done wait node1 .role_held false;wait node2 .role_held false;PUT /settings/free-dns {\"enabled\":true,\"qps\":2000};",
		"case=1:node1 stopped wait node1 .role_held false;\n",
		"case=1:node2 stopped wait node1 .role_held false;wait node2 .role_held false;\n",
		"the old hub never freed node2", "kept=a counted drop of the hub",
		"order=adopt_enrol step_fault_authority adopt_free_live adopt_customer ",
		"targets=2", "changed=2", "renamed=refused",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("%q is missing:\n%s", want, out)
		}
	}
}

// The plan of the client, made by the real jq: the server name and the DoH path come one line each on standard input and land
// in their own fields, and no argument holds either. It runs where jq is installed, the GitHub runner among them. Catches: the
// two swapped, the path left out, and either given to a command as an argument.
func TestAdoptScriptPlansTheQuestions(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed here")
	}
	out, _, _ := runBash(t, adoptSource+`
RD="$WORK"; REL="$WORK"
state_set fault_host_1 the-server-name; state_set fault_path_1 /the-doh-token
fetch_zone_ca() { :; }; vm_put() { :; }
jq() { echo "$*" >>"$WORK/argv"; command jq "$@"; }
vm() {
  case $2 in
    "cat $RD/zone-ca.pem") echo THE-CA ;;
    *"cat >$RD/dns.json") cat >"$WORK/plan" ;;
  esac
}
adopt_dns_right() { cat >/dev/null; }
adopt_dns_config
command jq -c '[.ca, .sni, .path, .source, [.nodes[].name]]' "$WORK/plan"
echo "argv=$(grep -cE 'the-server-name|the-doh-token' "$WORK/argv" || true)"
`)
	want := `["THE-CA\n","the-server-name","/the-doh-token","11.77.0.31",["node1","node2"]]` + "\nargv=0"
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r", "")); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The client of a case gets the plan on its standard input and writes the rows the case keeps. The commands are run here as the
// client machine runs them. Catches: the plan lost to another redirection, which leaves every case without a single row.
func TestAdoptScriptStartsTheClientOfACase(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
RD="$WORK"; echo THE-PLAN >"$WORK/dns.json"
printf '#!/bin/sh\necho "args=$*"\ncat\n' >"$WORK/adoptdns"; chmod +x "$WORK/adoptdns"
pkill() { :; }; pgrep() { return 1; }; setsid() { "$@"; }; sleep() { :; }
vm() { ( eval "$2"; wait ); }
adopt_dns_start clean
adopt_dns_stop "$WORK/kept"
cat "$WORK/kept"
`)
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r", "")); got != "args=--case clean\nTHE-PLAN" {
		t.Errorf("the client of the case got %q", got)
	}
}

// What the script asks as the customer after a case: the old session first and in its own jar, then the password and the TOTP
// code in a new one, the admin, ClickHouse until every answered name is there, the rule on both nodes and, last, each node's
// time. Catches: the new sign-in written over the old session's jar, a row read before the spool drained, a rule asked for
// under a name the node already holds an answer for, and a node's time not read or written under no name.
func TestAdoptScriptAsksAsTheCustomer(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
OUT="$WORK/out"; ADOPT_CASE=clean; d=$OUT/adopt/clean; mkdir -p "$d"
state_set fault_pw_1 pw; state_set fault_profile_1 p1; state_set adopt_totp JBSWY3DPEHPK3PXP; state_set adopt_before_at "$(now)"
: >"$WORK/secrets.list"
totp_code() { echo 123456; }
# What jq reads out of the answers below; the real filters are run where jq is (TestTheBodiesMadeFromStandardInput).
jq() {
  case "$*" in
    *.status*) sed -n 's/.*"status":"\([^"]*\)".*/\1/p' ;;
    *.ticket*) sed -n 's/.*"ticket":"\([^"]*\)".*/\1/p' ;;
    -cnR*) cat >/dev/null; echo "{}" ;;
    *) echo "{}" ;;
  esac
}
api() {
  echo "api $1 $2 jar=${API_JAR##*/} host=$API_HOST" >>"$WORK/calls"
  echo 200 >"$WORK/api.code"
  case $2 in
    /auth/login/password) echo '{"status":"mfa_required","ticket":"T1cketOfTheSignIn"}' ;;
    /auth/login/totp) echo '{"status":"authenticated"}' ;;
    *) echo '{}' ;;
  esac
}
admin_relogin() { echo 401 >"$WORK/api.code"; return 1; }
ag() {
  if [ "$2" = node-time ]; then echo "time $1 after $(grep -c '/rules ' "$WORK/calls")" >>"$WORK/times"; printf 'source\t^\t*\tof-%s\n' "$1"; return; fi
  # ClickHouse holds one of the two names the first time it is asked, and both afterwards.
  echo x >>"$WORK/reads"
  printf 'n1\tt\t1\n'
  [ "$(wc -l <"$WORK/reads")" -lt 2 ] || printf 'n2\tt\t1\n'
}
sleep() { :; }
printf '1\tnode1\tplain\tok\tn1\tNOERROR\t11.78.0.1\n1\tnode1\tdot\tok\tn2\tNOERROR\t11.78.0.1\n1\tnode1\tdot\tok\tn3\tFAIL\t-\n' >"$d/dns.tsv"
vm() {
  case $2 in
    *before-*) printf 'NOERROR\t11.78.0.1\n' ;;
    *after1-*) printf 'NOERROR\t11.78.0.1\n' ;;
    *after2-*) printf 'NOERROR\t0.0.0.0\n' ;;
  esac
}
adopt_after
echo "--login"; sed 's/\t[0-9]\{1,2\}$/\tAGE/' "$d/login.tsv"
echo "--ch"; cat "$d/ch.tsv"
echo "reads=$(wc -l <"$WORK/reads" | tr -d ' ')"
echo "--policy"; sed 's/\t[0-9]*$//' "$d/policy.tsv"
echo "--time"; cat "$d/time.tsv" "$WORK/times"
echo "--calls"; cat "$WORK/calls"
echo "listed=$(grep -c T1cketOfTheSignIn "$WORK/secrets.list")"
`)
	out = strings.ReplaceAll(out, "\r", "")
	for _, want := range []string{
		"--login\nsession_before\t200\tAGE\npassword\t200\tmfa_required\ntotp\t200\tauthenticated\nadmin\t401\tfail\n",
		"--ch\nn1\tt\t1\nn2\tt\t1\n",
		// Two reads until both names are there, and the one a minute later.
		"reads=3\n",
		"--policy\nnode1\tbefore\tNOERROR\t11.78.0.1\nnode2\tbefore\tNOERROR\t11.78.0.1\nnode1\tafter\tNOERROR\t0.0.0.0\nnode2\tafter\tNOERROR\t0.0.0.0\n",
		"api GET /me jar=before.jar host=panel.localhost\napi POST /auth/login/password jar=after.jar host=panel.localhost\napi POST /auth/login/totp jar=after.jar host=panel.localhost\napi POST /profiles/p1/rules jar=before.jar host=panel.localhost\n",
		"listed=1",
		// Each node's own reading under its name, asked once the rule is on the panel.
		"--time\nnode1\tsource\t^\t*\tof-node1\nnode2\tsource\t^\t*\tof-node2\ntime node1 after 1\ntime node2 after 1\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
}

// A node's time is asked for from nothing: chrony is stopped, the cookies it saved as it stopped are removed, it is started and
// read until the panel is selected. Catches: cookies removed while chrony runs, which writes them again as it stops, so that no
// key exchange is made with the converted panel; a reading taken before a source is selected; and a node with no source that
// ends the script instead of being written down.
func TestAdoptGuestNodeTime(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
ADOPT_GUEST_SOURCE=yes
. "$LABDIR/adopt-guest.sh"
CHRONY_DUMP="$WORK"
: >"$WORK/10.77.0.10.nts"
systemctl() { echo "systemctl $1 cookies=$(ls "$WORK"/*.nts 2>/dev/null | wc -l | tr -d ' ')" >>"$WORK/calls"; [ "$1" != stop ] || : >"$WORK/10.77.0.10.nts"; }
sleep() { SECONDS=$((SECONDS + 50)); }
chronyc() {
  case "$*" in
    "-c -n sources")
      echo x >>"$WORK/reads"
      if [ "$(wc -l <"$WORK/reads")" -lt 3 ]; then echo '^,?,10.77.0.10,0,6,0,4294967295,0,0,0'; else echo '^,*,10.77.0.10,10,6,17,1,0.000001,0.000002,0.0001'; fi ;;
    "-c -n authdata") echo '10.77.0.10,NTS,1,15,256,2,0,0,8,100' ;;
  esac
}
cmd_node_time
echo "reads=$(wc -l <"$WORK/reads" | tr -d ' ')"
cat "$WORK/calls"
echo "--none"
chronyc() { return 1; }
rc=0; cmd_node_time || rc=$?; echo "rc=$rc"
`)
	out = strings.ReplaceAll(out, "\r", "")
	want := "source\t^\t*\t10.77.0.10\t10\t6\t17\t1\t0.000001\t0.000002\t0.0001\n" +
		"auth\t10.77.0.10\tNTS\t1\t15\t256\t2\t0\t0\t8\t100\n" +
		"reads=3\nsystemctl stop cookies=1\nsystemctl start cookies=0\n--none\nrc=0"
	if got := strings.TrimSpace(out); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

// The guest's verbs for the nodes: the first admin by the command of the live panel with the one-time password in root's file
// alone, the inbox opened and put back as the layout had it, the hub's connections waited for, and the rows of one case only.
// Catches: a password printed, an inbox left open to the admin, a wait that ends with one node, and rows of another case.
func TestAdoptGuestNodeVerbs(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
ADOPT_GUEST_SOURCE=yes
. "$LABDIR/adopt-guest.sh"
ETC="$WORK/etc" SRV="$WORK/srv" COMPOSE_DIR="$WORK"
mkdir -p "$SRV/inbox"
mktemp() { mkdir -p "$WORK/tmp"; echo "$WORK/tmp"; }
chown() { echo "chown $1"; }
chmod() { echo "chmod $1"; }
install() { mkdir -p "$WORK/etc"; cp "$WORK/tmp/otp" "$WORK/etc/bootstrap-password"; }
docker() { echo "docker $*" >>"$WORK/docker"; echo 'one-time password: NEVERPRINTED' >"$WORK/tmp/otp"; }
cmd_admin_bootstrap labadmin
echo "kept=$(grep -c NEVERPRINTED "$ETC/bootstrap-password") left=$([ -e "$WORK/tmp" ] && echo yes || echo no)"
cat "$WORK/docker"
cmd_inbox open; cmd_inbox close
rc=0; cmd_inbox other || rc=$?; echo "other=$rc"
sleep() { SECONDS=$((SECONDS + 100)); }
cmd_peers() { echo "$found"; }
found="10.77.0.11 "; echo "one=[$(cmd_wait_peers 10.77.0.11 10.77.0.12)]"
rc=0; pg() { echo 2; }; cmd_wait_nodes 10.77.0.11 10.77.0.12 || rc=$?; echo "nodes-one=$rc"
found="10.77.0.11 10.77.0.12 "; rc=0; cmd_wait_nodes 10.77.0.11 10.77.0.12 || rc=$?; echo "nodes-two=$rc"
pg() { echo 1; }; rc=0; cmd_wait_nodes 10.77.0.11 10.77.0.12 || rc=$?; echo "heartbeat-one=$rc"
ch() { cat; }
cmd_dns_rows cut-step8 vmlab-faults.com
`)
	out = strings.ReplaceAll(out, "\r", "")
	for _, want := range []string{
		"kept=1 left=no",
		"ctrlz-admin bootstrap --username labadmin --out-file /out/otp",
		"chown 65532:65532\nchmod 0700\nchown root:65532\nchmod 0750\nother=2",
		"one=[10.77.0.11 ]", "nodes-one=1", "nodes-two=0", "heartbeat-one=1",
		"qname_norm LIKE '%-cut-step8.blk.vmlab-faults.com' OR qname_norm LIKE '%-cut-step8.ok.vmlab-faults.com'",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("want %q in:\n%s", want, out)
		}
	}
	if strings.Contains(out, "NEVERPRINTED") {
		t.Errorf("the one-time password is printed:\n%s", out)
	}
}

// The old panel is built with the lab tag: a release build refuses the private addresses the lab's nodes have, and no node
// would enrol. The whole of the runner's preparation is run, over a small old tree in a repository of its own and stubs for
// Docker and containerd. The Dockerfile Docker is given is the old one with the tag on the build of ctrlz alone, its context
// is the old tree, and the tree that goes to the panel machine holds the published Dockerfile unchanged, since its commit
// names the images. Catches: the image built from the tree's own Dockerfile again, the tag on another line, and the tree
// edited in place.
func TestAdoptScriptBuildsTheOldPanelWithTheLabTag(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
HERE="$LABDIR"; REPO="$WORK/repo"; ADOPT_OLD_REF=HEAD
# A path with a drive letter, on a Windows machine, is a host name to GNU tar without this; elsewhere it changes nothing.
export TAR_OPTIONS=--force-local
mkdir -p "$REPO/deploy/docker" "$REPO/deploy/compose" "$REPO/deploy/host" "$REPO/scripts/adoptlab"
# The two build lines of the published tree (09ed8b57), the second one as it stands there.
cat >"$REPO/deploy/docker/Dockerfile" <<'DF'
FROM gobuilder:1@sha256:aa AS build
RUN go mod download
RUN CGO_ENABLED=0 GOFLAGS=-trimpath go build -ldflags="-s -w" -o /out/ctrlz ./cmd/ctrlz \
 && mkdir -p /out/bin
DF
echo 'FROM node:26@sha256:bb AS build' >"$REPO/deploy/docker/web.Dockerfile"
printf 'services:\n  db:\n    image: somedb:1@sha256:%064d\n' 0 >"$REPO/deploy/compose/docker-compose.yml"
echo standin >"$REPO/scripts/adoptlab/web-standin.mjs"
echo unit >"$REPO/deploy/host/unit"
git -c init.defaultBranch=main init -q "$REPO"
git -C "$REPO" config core.autocrlf false
git -C "$REPO" add -A
git -C "$REPO" -c user.name=t -c user.email=t@localhost commit -qm old
docker() {
  case $1 in
    save) : >"$3" ;;
    build)
      case " $* " in
        *" ctrlz/panel:dev "*)
          local file= context=
          while [ $# -gt 0 ]; do [ "$1" != -f ] || file=$2; context=$1; shift; done
          cp "$file" "$WORK/used.Dockerfile"
          echo "context=${context#"$WORK"/}" >"$WORK/context"
          ;;
      esac ;;
  esac
}
# An export writes a whole archive, as ctr does: the entries of an image, the names the check asks for last.
ctr() {
  case "$*" in
    version) printf 'Client:\n  Version: v2.9\n' ;;
    *"images export --help") echo "  --local  Run export locally" ;;
    *"images export "*)
      local a=("$@") d="$WORK/image"
      echo "export $*" >>"$WORK/exports"
      mkdir -p "$d"; : >"$d/oci-layout"; : >"$d/index.json"; : >"$d/manifest.json"
      tar -C "$d" -cf "${a[-2]}" index.json manifest.json oci-layout ;;
  esac
}
chown() { :; }
adopt_old_inputs
cat "$WORK/context"
grep -c -- ' --local --platform linux/amd64 ' "$WORK/exports"
echo "--used"; cat "$WORK/used.Dockerfile"
echo "--published"; tar -xOf "$WORK/adopt-pack.tar" oldtree/deploy/docker/Dockerfile
`)
	out = strings.ReplaceAll(out, "\r", "")
	// The runner's ctr is named once in the log, the evidence of which exporter wrote the archives.
	logged, said, found := strings.Cut(out, "vmlab: the images are exported by ")
	if !found || !strings.HasPrefix(said, "Client: Version: v2.9") {
		t.Fatalf("the version of ctr is not logged:\n%s", out)
	}
	_, said, _ = strings.Cut(said, "\n")
	out = logged[:strings.LastIndexByte(logged, '\n')+1] + said
	published := "FROM gobuilder:1@sha256:aa AS build\nRUN go mod download\n" +
		"RUN CGO_ENABLED=0 GOFLAGS=-trimpath go build -ldflags=\"-s -w\" -o /out/ctrlz ./cmd/ctrlz \\\n && mkdir -p /out/bin\n"
	used := strings.Replace(published, "go build ", "go build -tags ctrlz_lab ", 1)
	want := "context=adopt-pack/oldtree\n1\n--used\n" + used + "--published\n" + published
	if out != want {
		t.Errorf("got:\n%s\nwant:\n%s", out, want)
	}
}

// A Dockerfile the tag cannot be put on stops the step, so that no release build reaches the lab under the old panel's name.
// Catches: a Dockerfile with no build of ctrlz, one with two, and one whose own -tags would win over the lab's, taken as done.
func TestAdoptScriptLabTagIsPutOnOneLineOrTheStepStops(t *testing.T) {
	out, _, _ := runBash(t, adoptSource+`
try() { printf '%s\n' "$2" >"$WORK/df"; if adopt_lab_dockerfile "$WORK/df" >/dev/null; then echo "$1=built"; else echo "$1=stopped"; fi; }
try one 'RUN go build -o /out/ctrlz ./cmd/ctrlz'
try none 'RUN go build -o /out/ctrlz-node ./cmd/ctrlz-node'
try two $'RUN go build -o /a ./cmd/ctrlz\nRUN go build -o /b ./cmd/ctrlz'
try tagged 'RUN go build -tags netgo -o /out/ctrlz ./cmd/ctrlz'
`)
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r", "")); got != "one=built\nnone=stopped\ntwo=stopped\ntagged=stopped" {
		t.Errorf("got %q", got)
	}
}

// The nodes get their snap daemon back before they are enrolled: the node.sh of the live build fails an install whose
// `snap refresh --hold` finds no daemon, and the lab's seed masks it. Every snap unit the seed masks is unmasked, the socket is
// started and the seeding waited for, on both nodes and before the first enrolment. Catches: the unmask left out or one unit of
// it, the verb not run for a node, and run once the node is already installed.
func TestAdoptNodesRunTheirSnapDaemon(t *testing.T) {
	seed, err := os.ReadFile(filepath.Join(scriptDir(t), "infra.sh"))
	if err != nil {
		t.Fatal(err)
	}
	masked := regexp.MustCompile(`snapd\.[a-z.]*[a-z]`).FindAllString(string(seed), -1)
	if len(masked) == 0 {
		t.Fatal("infra.sh masks no snap unit, so this test proves nothing: look at what the seed does now")
	}
	out, _, _ := runBash(t, `set -Eeuo pipefail
ADOPT_GUEST_SOURCE=yes
. "$LABDIR/adopt-guest.sh"
systemctl() { echo "systemctl $*"; }
snap() { echo "snap $*"; }
timeout() { shift; "$@"; }
cmd_snapd
`)
	lines := strings.Split(strings.TrimSpace(strings.ReplaceAll(out, "\r", "")), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "systemctl unmask ") || lines[1] != "systemctl start snapd.socket" || lines[2] != "snap wait system seed.loaded" {
		t.Fatalf("want the unmask, the socket and the wait for the seeding, got %q", lines)
	}
	for _, unit := range masked {
		if !slices.Contains(strings.Fields(lines[0]), unit) {
			t.Errorf("the seed masks %s and the node keeps it masked: %q", unit, lines[0])
		}
	}
	out, _, _ = runBash(t, adoptSource+`
for f in adopt_node_bundle adopt_release_build adopt_admin adopt_domain adopt_import_node step_fault_authority adopt_customer adopt_dns_config; do eval "$f() { :; }"; done
ag() { echo "ag $1 $2"; }
put_guest() { echo "put $1"; }
adopt_enrol() { echo enrol; }
step_old_nodes
`)
	want := "ag panel prepare-lab\nput node1\nag node1 snapd\nput node2\nag node2 snapd\nenrol"
	if got := strings.TrimSpace(strings.ReplaceAll(out, "\r", "")); got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

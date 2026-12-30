package vmlab

import (
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// labCalls sources the step files as the runner does.
const labCalls = `set -Eeuo pipefail
SCENARIO=secrecy
. "$LABDIR/lib.sh"
. "$LABDIR/infra.sh"
. "$LABDIR/steps.sh"
. "$LABDIR/faultlib.sh"
. "$LABDIR/steps-secrecy.sh"
echo 1800000000 >"$WORK/clock"
sleep() { echo $(( $(command cat "$WORK/clock") + ${1%.*} )) >"$WORK/clock"; }
`

// TestTheLabSignsInAgainAfterItsSessionsEnded: the panel of the stub ends the admin's session after 900 idle seconds and a
// customer's after 7200, as the product does (session.AdminIdle and session.Idle). The readings and the changes after such a
// wait work, and a panel that does not answer is nothing, not a closed flap window. Catches: no login after a 401 of the
// admin, so that every reading after a long wait is \`unread\`; a rule change with the cookie made at the start of the run,
// which the panel refuses; and a fault_flapped or fault_field that takes the body of a refusal, or no answer, for \`no\`.
func TestTheLabSignsInAgainAfterItsSessionsEnded(t *testing.T) {
	out, work, _ := runBash(t, labCalls+`
totp_code() { echo 123456; }
now() { command cat "$WORK/clock"; }
curl() {
  local o= j= m= u= t idle last code=200 who=admin
  while [ $# -gt 0 ]; do
    case $1 in
      -o) o=$2; shift ;;
      -b) j=$2; shift ;;
      -X) m=$2; shift ;;
      https://*/api/v1*) u=${1#https://*/api/v1} ;;
    esac
    shift
  done
  command cat >/dev/null
  t=$(command cat "$WORK/clock")
  idle=900
  case $j in */tjar*) who=customer; idle=7200 ;; esac
  last=$(command cat "$WORK/$who.last" 2>/dev/null || echo 0)
  case $u in /auth/login*) ;; *) [ $((t - last)) -le $idle ] || code=401 ;; esac
  [ $code = 401 ] || echo "$t" >"$WORK/$who.last"
  echo "$who $m $u $code" >>"$WORK/requests"
  echo '{}' >"$o"
  printf '%s' $code
}
jq() {
  case "$*" in
    -cn*) [ "$1" != -cnR ] || command cat >/dev/null; echo '{}' ;;
    *alerts.json*) echo 1 ;;
    # A filter with a default gives it over any body, a refusal's too.
    *dns_flap_until*) command cat >/dev/null; echo - ;;
    *) command cat >/dev/null; echo value ;;
  esac
}
state_set admin_password the-admin-password
state_set totp_secret TOTPSEEDOFTHEADMIN
state_set admin_ready 1
state_set node_id_node1 n1
state_set fault_profile_1 p1
state_set fault_pw_1 the-password-of-customer-one
admin_session
sleep 1000; echo "flapped=$(fault_flapped node1)"
sleep 1000; echo "field=$(fault_field node1 .dns_withdrawn)"
sleep 1000; echo "alerts=$(fault_alerts dns_flap node1)"
sleep 1000; admin_fresh; echo "fresh=$(command cat "$WORK/api.code")"
fault_change 1 first; echo "change=$(command cat "$WORK/api.code")"
sleep 8000; fault_change 1 later; echo "later=$(command cat "$WORK/api.code")"
curl() { command cat >/dev/null; printf 000; }
echo "silent=[$(fault_flapped node1)]"
`)
	var got []string
	for _, l := range strings.Split(out, "\n") {
		if ok, _ := regexp.MatchString(`^[a-z]+=`, l); ok {
			got = append(got, l)
		}
	}
	want := "flapped=no field=value alerts=1 fresh=200 change=200 later=200 silent=[]"
	if strings.Join(got, " ") != want {
		t.Errorf("after the sessions ended the lab read %q, want %q:\n%s", strings.Join(got, " "), want, out)
	}
	requests, err := os.ReadFile(filepath.Join(work, "requests"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(requests), "customer POST /profiles/p1/rules 200"); n != 2 {
		t.Errorf("%d rules were added with the customer's session, want 2:\n%s", n, requests)
	}
}

// TestNoSecretOfTheLabIsOnACommandLine: the sign-ins, the customers, the L13 Endpoint and the SMS probe run over stubs that
// write down every argument of every command a secret could reach. No value of secrets.list and no TOTP code is among them,
// and the values the run made are on that list: the judge searches the log directory for them and the machines are searched
// for them. Catches: a password, one-time password or code given to jq as --arg; a step-up token given to curl as the value
// of -H; the TOTP key given to openssl as -macopt; and a session cookie, a step-up token or the L13 resolver ID left off the
// list.
func TestNoSecretOfTheLabIsOnACommandLine(t *testing.T) {
	_, work, _ := runBash(t, labCalls+`
date() { case "$*" in +%s) command cat "$WORK/clock" ;; *) command date "$@" ;; esac; }
record() { printf '%s\n' "$*" >>"$WORK/argv"; }
for c in grep awk sed cut tr head xxd base32 openssl od; do
  eval "$c() { record $c \"\$@\"; command $c \"\$@\"; }"
done
curl() {
  record curl "$@"
  local o= j=
  while [ $# -gt 0 ]; do
    case $1 in
      -o) o=$2; shift ;;
      -c) j=$2; shift ;;
      -H) case $2 in @*) command cat "${2#@}" >>"$WORK/headers" ;; esac; shift ;;
    esac
    shift
  done
  command cat >/dev/null
  printf '# Netscape HTTP Cookie File\n\n#HttpOnly_h\tFALSE\t/\tTRUE\t0\t__Host-ctrlz_session\tsession-cookie-of-%s\n' "${j##*/}" >"$j"
  echo '{}' >"$o"
  printf 200
}
jq() {
  record jq "$@"
  case "$1" in
    -cnR) command cat >>"$WORK/jq-stdin"; echo '{}'; return ;;
    -cn) echo '{}'; return ;;
  esac
  command cat >/dev/null
  case "$*" in
    *one_time_password*) echo one-time-password-of-a-customer ;;
    *.secret*) echo GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ ;;
    *resolver_id*) echo ridofthel13endpoint ;;
    *doh_url*) echo https://doh.zone.test/dns-query/dohpathtokenvalue ;;
    *.url*) echo https://claim.lab.test/s/claimlinktokenvalue ;;
    *.token*) echo step-up-token-of-the-stub ;;
    *.ready*) echo true ;;
    *.host*) echo abcdefghij1234.zone.test ;;
    *) echo some-id ;;
  esac
}
vm() {
  record vm "$@"
  local in
  in=$(command cat)
  case "$in $*" in
    *bootstrap-password*) echo 'one-time password: LABSTUBLABSTUBLABSTUBLAB' ;;
    *claim-link*) printf 200 ;;
    *psql*) echo 0 ;;
  esac
}
admin_session
l13_endpoint
fault_customer 1
sec_sms
`)
	read := func(name string) string {
		b, err := os.ReadFile(filepath.Join(work, name))
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	argv, secrets := read("argv"), strings.Fields(read("secrets.list"))
	for _, cmd := range []string{"curl ", "jq ", "openssl ", "vm "} {
		if !strings.Contains(argv, "\n"+cmd) {
			t.Fatalf("no call of %s was recorded:\n%s", cmd, argv)
		}
	}
	for i, s := range secrets {
		if len(s) >= 8 && strings.Contains(argv, s) {
			t.Errorf("the secret on line %d of secrets.list is on a command line", i+1)
		}
	}
	codes := regexp.MustCompile(`(?m)^\d{6}$`).FindAllString(read("jq-stdin"), -1)
	if len(codes) == 0 {
		t.Fatal("no TOTP code was given to jq on standard input")
	}
	for _, c := range codes {
		if regexp.MustCompile(`(^|[^0-9a-f])` + c + `([^0-9a-f]|$)`).MatchString(argv) {
			t.Error("a TOTP code is on a command line")
		}
	}
	// The key behind the codes, as hex: the bytes of RFC 6238's test secret.
	if strings.Contains(argv, "3132333435363738393031323334353637383930") {
		t.Error("the TOTP key is on a command line")
	}
	listed := "\n" + strings.Join(secrets, "\n") + "\n"
	for _, want := range []string{
		"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", "one-time-password-of-a-customer", "LABSTUBLABSTUBLABSTUBLAB",
		"ridofthel13endpoint", "claimlinktokenvalue", "dohpathtokenvalue", "step-up-token-of-the-stub",
		"session-cookie-of-jar", "session-cookie-of-tjar", "session-cookie-of-tjar1", "session-cookie-of-tjar-sms",
	} {
		if !strings.Contains(listed, "\n"+want+"\n") {
			t.Errorf("%q is not on secrets.list, so no search looks for it", want)
		}
	}
	// The step-up token still reaches the request, from a file.
	if !strings.Contains(read("headers"), "X-Ctrlz-Step-Up: step-up-token-of-the-stub") {
		t.Error("the step-up header was not sent")
	}
}

// TestTheTOTPCodeOfTheLab: the codes the lab computes without giving openssl the key are those of RFC 6238, appendix B
// (SHA-1, the last six digits). Catches: a wrong pad, a wrong order of the two digests, or a lost zero byte.
func TestTheTOTPCodeOfTheLab(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
date() { echo "$T"; }
for T in 59 1111111109 1111111111 1234567890 2000000000; do
  totp_code GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ; echo
done
`)
	if want := "287082\n081804\n050471\n005924\n279037\n"; out != want {
		t.Errorf("the codes are\n%s\nwant\n%s", out, want)
	}
}

// TestTheBodiesMadeFromStandardInput: every filter the lab gives jq_secret, run by the real jq, puts each line of standard
// input into its own field, a quote and a backslash of a password included. It runs where jq is installed, the GitHub runner
// among them. Catches: a filter that jq refuses, two fields swapped, a value taken as JSON instead of text, and a jq_secret
// without -R or -n.
func TestTheBodiesMadeFromStandardInput(t *testing.T) {
	if _, err := exec.LookPath("jq"); err != nil {
		t.Skip("jq is not installed here")
	}
	filters := map[string]string{}
	re := regexp.MustCompile(`jq_secret '([^']+)'`)
	for _, name := range []string{"lib.sh", "faultlib.sh", "steps.sh", "steps-secrecy.sh", "adoptnodes.sh"} {
		b, err := os.ReadFile(filepath.Join(scriptDir(t), name))
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range re.FindAllStringSubmatch(string(b), -1) {
			filters[m[1]] = ""
		}
	}
	const q, s = `a"b\c d`, `true`
	for filter, want := range map[string]string{
		`{code: input}`:                                                       `{"code":"a\"b\\c d"}`,
		`{code: input, saved: true}`:                                          `{"code":"a\"b\\c d","saved":true}`,
		`{ticket: input, totp_code: input}`:                                   `{"ticket":"a\"b\\c d","totp_code":"true"}`,
		`{new_password: input}`:                                               `{"new_password":"a\"b\\c d"}`,
		`{username: input, password: input}`:                                  `{"username":"a\"b\\c d","password":"true"}`,
		`{phone: input, password: input}`:                                     `{"phone":"a\"b\\c d","password":"true"}`,
		`{current_password: input, new_password: input}`:                      `{"current_password":"a\"b\\c d","new_password":"true"}`,
		`{username: input, password: input, totp_code: input}`:                `{"username":"a\"b\\c d","password":"true","totp_code":"000123"}`,
		`{code: input, for: {method: input, path: input}}`:                    `{"code":"a\"b\\c d","for":{"method":"true","path":"000123"}}`,
		`{password: input, for: {method: "POST", path: "/account/password"}}`: `{"password":"a\"b\\c d","for":{"method":"POST","path":"/account/password"}}`,
	} {
		if _, used := filters[filter]; !used {
			t.Errorf("the scripts give jq_secret no filter %s any more", filter)
		}
		delete(filters, filter)
		out, _, _ := runBash(t, `set -Eeuo pipefail
. "$LABDIR/lib.sh"
jq_secret '`+filter+`' "$V1" "$V2" 000123
`, "V1="+q, "V2="+s)
		if got := strings.TrimSpace(out); got != want {
			t.Errorf("jq_secret %s gave %s, want %s", filter, got, want)
		}
	}
	for filter := range filters {
		t.Errorf("no case for the filter %s of the scripts", filter)
	}
}

package vmlab

// The names `firstcat` asks, held to the answers its judge wants under the profile the scripts really save. The judge's
// stand-in evidence is built from the judge's own table and the steps' self tests stub the nodes, so neither can see a name
// that the customer's rule does not match; such a name turns the run red only after the hours of the virtual machines.

import (
	"context"
	"encoding/json"
	"io/fs"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/blob"
	"github.com/Kup1ng/CtrlZ-Shared/gtable"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/policy"
	"github.com/Kup1ng/CtrlZ-Shared/rules"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/base"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/basegen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
)

// fcSavedScript runs the functions of the scripts that save something in the test profile, or put a name on the never-proxied
// list, with every machine and the panel stubbed, and prints each request they made. jq is a stand-in that only fills the
// values into the object, so that the test runs where no jq is installed.
const fcSavedScript = `
jq() {
  if [ "$1" != -cn ]; then cat >/dev/null; echo x; return; fi
  shift
  local -a v=()
  while [ "$1" = --arg ]; do v+=("$2" "$3"); shift 3; done
  local f=$1 i
  for ((i = 0; i < ${#v[@]}; i += 2)); do f=${f//\$${v[i]}/\"${v[i+1]}\"}; done
  printf '%s\n' "$f"
}
api_ok() { printf '%s\t%s\t%s\n' "$1" "$2" "${3-}" >>"$WORK/requests"; }
api() { api_ok "$@"; echo 202 >"$WORK/api.code"; }
nf_customer() { api_ok "$@"; }
vms() { cat >/dev/null; }
for f in vm log state_set secret_add totp_code jq_secret admin_relogin fault_customer fault_login adopt_session_before \
  fc_routes fc_claim fc_put_words adopt_policy fc_poll fc_dns_plan adopt_dns_wait adopt_dns_start fc_wait_answers fc_word fc_state; do
  eval "$f() { :; }"
done
state_get() { echo 1; }
fc_case() { ADOPT_CASE=$1; mkdir -p "$OUT/adopt/$1"; }
fc_begin() { fc_case "$1"; }
fc_wait_new() { echo 2; }
REL=$WORK
mkdir -p "$REL/firstcat"
printf '%s' "$PROBE" >"$REL/firstcat/probe-service"
adopt_customer
step_fc_profile
step_fc_add_name
printf 'NAMES\t%s\n' "$FC_NAMES"
cat "$WORK/requests"
`

// fcSeedWire is the wire id of the seed's row whose first columns are key.
func fcSeedWire(t *testing.T, seed fs.FS, file string, key ...string) uint16 {
	t.Helper()
	b, err := fs.ReadFile(seed, file)
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Columns []string `json:"columns"`
		Rows    [][]any  `json:"rows"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		t.Fatal(err)
	}
	col := slices.Index(doc.Columns, "wire_id")
	for _, r := range doc.Rows {
		match := col >= 0 && len(r) == len(doc.Columns)
		for i, k := range key {
			match = match && r[i] == k
		}
		if match {
			if n, ok := r[col].(float64); ok {
				return uint16(n)
			}
		}
	}
	t.Fatalf("%s has no row %v", file, key)
	return 0
}

func fcTable(t *testing.T, kind gtable.Kind, entries []gtable.Entry) *gtable.Table {
	t.Helper()
	d, err := (&gtable.Builder{Kind: kind, CatalogVersion: 1, Key: [16]byte{1}, Entries: entries}).Build()
	if err != nil {
		t.Fatal(err)
	}
	tb, err := gtable.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	return tb
}

func fcEntry(t *testing.T, name string, exact bool, wire uint32) gtable.Entry {
	t.Helper()
	n, err := names.ParseUser(name)
	if err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	return gtable.Entry{Name: slices.Clone(n.Wire()), Exact: exact, Wire: wire}
}

// fcTrueAnswer is the lab's authority: every name has the site's address.
type fcTrueAnswer struct{}

func (fcTrueAnswer) Lookup(_ context.Context, n names.Name, _ uint16, _ policy.ResolveParams) (*policy.TrueAnswer, error) {
	a := netip.MustParseAddr(adoptAllowed).As4()
	return &policy.TrueAnswer{Chain: []names.Name{n}, Answer: []policy.RR{{Name: n, Type: policy.TypeA, Class: policy.ClassIN, TTL: 60, Data: a[:]}}}, nil
}

// Every name the night's `names` asks in the lab, and a name below each kind as the client asks it, gets from the node's own
// evaluator what the judge wants of it: with no catalogue, with the made base, and with red on the never-proxied list.
//
// Mutations: FC_NAMES asking the apex `blk.SUFFIX`, which the rule `*.blk.SUFFIX` does not match and the Default Rule then
// redirects; the judge's names apart from the script's; the service, the filter, the Default Rule or the rule for the probe's
// name no longer saved; and add-name putting another name on the list.
func TestFirstCatNamesAnswerAsTheSavedProfileSays(t *testing.T) {
	seed := os.DirFS(filepath.Join("..", "..", "migrations", "seed"))
	made, err := basegen.Build(basegen.Options{Variant: basegen.First, Suffix: fcSuffix, Seed: seed,
		Now: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	var services []base.Service
	if err := json.Unmarshal(made.Files[base.FileServices], &services); err != nil {
		t.Fatal(err)
	}
	var serviceRows []gtable.Entry
	var probe uint32
	for _, s := range services {
		if s.Slug == made.ProbeSlug {
			probe = s.WireID
		}
		for _, d := range s.Domains {
			serviceRows = append(serviceRows, fcEntry(t, d.Pattern, d.Kind == check.KindFull, s.WireID))
		}
	}
	var government []gtable.Entry
	for _, n := range strings.Fields(string(made.Files[base.FileGovernment])) {
		government = append(government, fcEntry(t, n, false, 0))
	}
	// Of the never-proxied list only the rows of the lab's zone can cover a name that is asked here.
	var direct []gtable.Entry
	for _, line := range strings.Split(string(made.Files[base.FileNoRedirect]), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && strings.HasSuffix(f[1], "."+fcSuffix) {
			direct = append(direct, fcEntry(t, f[1], f[0] == string(check.ScopeHost), 0))
		}
	}

	out, _, _ := runBash(t, fcSource+fcSavedScript, "PROBE="+made.ProbeSlug)

	spec := &blob.Spec{}
	var asked []string
	var added []gtable.Entry
	// The objects are jq programs, whose keys are bare.
	bare := regexp.MustCompile(`([{,])([a-z_][a-z0-9_]*):`)
	body := func(s string, v any) {
		t.Helper()
		if err := json.Unmarshal([]byte(bare.ReplaceAllString(s, `$1"$2":`)), v); err != nil {
			t.Fatalf("the body %s does not read: %v", s, err)
		}
	}
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		f := strings.Split(strings.TrimRight(line, "\r"), "\t")
		if f[0] == "NAMES" && len(f) == 2 {
			asked = strings.Fields(f[1])
			continue
		}
		if len(f) != 3 {
			t.Fatalf("a line of no request: %q", line)
		}
		method, url := f[0], f[1]
		switch {
		case url == "/catalog/lists/no-redirect":
			var b struct {
				Add []struct {
					Pattern string `json:"pattern"`
				} `json:"add"`
			}
			body(f[2], &b)
			for _, a := range b.Add {
				added = append(added, fcEntry(t, a.Pattern, false, 0))
			}
		case !strings.HasPrefix(url, "/profiles/"):
			// The Endpoint, the account and the rebuild change no verdict.
		case method == "POST" && strings.HasSuffix(url, "/rules"):
			var b struct {
				Patterns []string `json:"patterns"`
				Action   string   `json:"action"`
			}
			body(f[2], &b)
			if b.Action != "block" {
				t.Fatalf("a rule with the action %q, which this model does not know", b.Action)
			}
			for _, p := range b.Patterns {
				parsed, err := rules.Parse(p)
				if err != nil {
					t.Fatalf("the rule %q: %v", p, err)
				}
				spec.Rules = append(spec.Rules, blob.RuleSpec{ID: [16]byte{byte(len(spec.Rules) + 1)}, Pattern: parsed, Action: blob.ActBlock})
			}
		case method == "PUT" && strings.Contains(url, "/services/"):
			var b struct {
				Enabled bool   `json:"enabled"`
				Action  string `json:"action"`
			}
			body(f[2], &b)
			if path.Base(url) != made.ProbeSlug || !b.Enabled || b.Action != "block" {
				t.Fatalf("the service of the profile is %s %s", url, f[2])
			}
			spec.Services = append(spec.Services, blob.ServiceSpec{Wire: probe, Action: blob.ActBlock})
		case method == "PUT" && strings.HasSuffix(url, "/filters/government"):
			var b struct {
				Enabled bool `json:"enabled"`
			}
			body(f[2], &b)
			if !b.Enabled {
				t.Fatalf("the filter is saved off: %s", f[2])
			}
			spec.Filters = append(spec.Filters, blob.FilterSpec{FilterID: fcSeedWire(t, seed, "catalog_filter.json", "government"),
				ModeWire: fcSeedWire(t, seed, "catalog_filter_mode.json", "government", "standard")})
		case method == "PATCH" && strings.HasSuffix(url, "/options"):
			var b struct {
				Default struct {
					Action string `json:"action"`
					Target struct {
						Kind string     `json:"kind"`
						IPv4 netip.Addr `json:"ipv4"`
					} `json:"target"`
				} `json:"default_rule"`
			}
			body(f[2], &b)
			if b.Default.Action != "redirect" || b.Default.Target.Kind != "ip" {
				t.Fatalf("the Default Rule is %s", f[2])
			}
			spec.Default, spec.DefaultTarget = blob.ActRedirect, &blob.TargetSpec{Kind: blob.TargetIP, V4: b.Default.Target.IPv4}
		default:
			t.Fatalf("a change of the profile that this model does not know: %s %s", method, url)
		}
	}
	var want []string
	for _, k := range fcKinds {
		want = append(want, fcName(k))
	}
	if !slices.Equal(asked, want) {
		t.Fatalf("`names` asks %v and the judge reads %v", asked, want)
	}

	czpb, err := blob.Build(spec)
	if err != nil {
		t.Fatal(err)
	}
	profile, err := blob.Open(czpb)
	if err != nil {
		t.Fatal(err)
	}
	stack := policy.NewStack(profile, nil, nil)
	// The name the night's probe asks every second, read from the words file: the runbook's custom rule blocks it.
	probed := regexp.MustCompile(`dig \+time=1 \+tries=1 (\S+) A `).FindStringSubmatch(nightWords(t))
	if probed == nil {
		t.Fatal("the words file asks no name in its probe")
	}
	for _, state := range []string{"before", "after", "added"} {
		// With no catalogue a node holds no table and takes every name for one that is never proxied (D42).
		env := &policy.Env{NeverProxied: (&policy.CatalogSet{}).NeverProxied}
		if state != "before" {
			list := direct
			if state == "added" {
				list = append(slices.Clone(direct), added...)
			}
			filter := policy.FilterWire(fcSeedWire(t, seed, "catalog_filter.json", "government"),
				fcSeedWire(t, seed, "catalog_filter_mode.json", "government", "standard"))
			cat, err := policy.NewCatalog(fcTable(t, gtable.KindService, serviceRows),
				map[uint32]*gtable.Table{filter: fcTable(t, gtable.KindFilter, government)}, nil, fcTable(t, gtable.KindNoRedirect, list), policy.Rewrite{})
			if err != nil {
				t.Fatal(err)
			}
			set, err := policy.NewCatalogSet(cat)
			if err != nil {
				t.Fatal(err)
			}
			env = &policy.Env{Cat: set.Cat, NeverProxied: set.NeverProxied}
		}
		answers := func(name, want string) {
			n, err := names.ParseUser(name)
			if err != nil {
				t.Fatalf("%s: %v", name, err)
			}
			got := policy.Decide(context.Background(), &policy.Input{Name: n, QType: policy.TypeA, Now: 1, Protocol: policy.ProtoUDP},
				stack, env, fcTrueAnswer{})
			var addrs []string
			for _, r := range got.Answer.Answer {
				if a, ok := r.Addr(); ok {
					addrs = append(addrs, a.String())
				}
			}
			if got.Answer.RCode != policy.RCodeNoError || !slices.Equal(addrs, []string{want}) {
				t.Errorf("%s: %s answers %v (rcode %d, stage %s), and %s is wanted", state, name, addrs, got.Answer.RCode, got.Stage, want)
			}
		}
		for i, kind := range fcKinds {
			for _, name := range []string{asked[i], "q1-node1-plain-run." + kind + "." + fcSuffix} {
				answers(name, fcValue(state, kind))
			}
		}
		answers(probed[1], adoptBlocked)
	}
}

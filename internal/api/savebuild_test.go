package api

import (
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// p2-profiles 10.2 S10 (T-403): no value the save path takes may keep a profile from reaching the nodes. A profile the blob
// builder or the compiler refuses keeps answering DNS by its last good version while the panel shows every change as saved. This
// file sends boundary values through the routes and compiles the tenant on the database after what was taken;
// savebuild_guard_test.go holds that every request member and every refusal has its walk here.

// The cases of the walk.
const (
	sbTargets   = "targets"
	sbPatterns  = "patterns"
	sbSuffix    = "suffix"
	sbFolders   = "folders"
	sbExpiry    = "expiry"
	sbOptions   = "options"
	sbBlockPage = "block page"
	sbFilters   = "filters"
	sbServices  = "services"
	sbProfiles  = "profiles"
	sbDocuments = "documents"
	sbStored    = "stored"
)

func sbCases() map[string]func(*sb) {
	return map[string]func(*sb){
		sbTargets: (*sb).targets, sbPatterns: (*sb).patterns, sbSuffix: (*sb).suffix, sbFolders: (*sb).folders, sbExpiry: (*sb).expiry,
		sbOptions: (*sb).options, sbBlockPage: (*sb).blockPage, sbFilters: (*sb).filters, sbServices: (*sb).services,
		sbProfiles: (*sb).profiles, sbDocuments: (*sb).documents, sbStored: (*sb).stored,
	}
}

// TestSaveBuild runs the cases, each on a tenant of its own.
//
// Mutant (one for each case): the save path takes a value the builder refuses, or a stored value an older save path took keeps
// its profile frozen.
func TestSaveBuild(t *testing.T) {
	cases := sbCases()
	for _, name := range slices.Sorted(maps.Keys(cases)) {
		t.Run(name, func(t *testing.T) { cases[name](newSB(t)) })
	}
}

// sb is one tenant with one profile under test.
type sb struct {
	t      *testing.T
	f      *frig
	c      *client
	tenant uuid.UUID
	db     *compiler.DB
	id     string
	keys   int
}

func newSB(t *testing.T) *sb {
	t.Helper()
	f := newFrig(t, frigOpts{})
	tenant, user := f.env.A.Tenant, f.env.A.User
	f.env.Exec(t, `INSERT INTO ctrlz.tenant_entitlements (tenant_id, max_profiles, max_wildcards_per_profile) VALUES ($1, 1000, 10000)
		ON CONFLICT (tenant_id) DO UPDATE SET max_profiles = 1000, max_wildcards_per_profile = 10000`, tenant)
	s := &sb{t: t, f: f, tenant: tenant, c: f.reauthed(tenant, user), db: compiler.NewDB(f.env.DB.Store(f.env.Ctx, t, store.RoleCompiler))}
	s.id = s.profile("Walk")
	return s
}

// send advances the clock past the rate limits and makes one request of the tenant.
func (s *sb) send(method, path string, body any) *resp {
	s.t.Helper()
	s.f.ck.add(2 * time.Second)
	for _, op := range []string{":import", ":duplicate", ":upload", "rules:batch"} {
		if strings.HasSuffix(path, op) {
			s.keys++
			return s.c.do(method, path, body, map[string]string{"Idempotency-Key": fmt.Sprintf("sb-%d-%s", s.keys, uuid.NewString()[:8])})
		}
	}
	return s.c.do(method, path, body)
}

func (s *sb) profile(name string) string {
	s.t.Helper()
	// The answer of createProfile is ProfileCreated: the profile is a member of it.
	var out struct{ Profile struct{ ID uuid.UUID } }
	s.send("POST", "/profiles", map[string]any{"name": name, "kind": "custom"}).want(201, "").json(&out)
	return out.Profile.ID.String()
}

func (s *sb) base() string { return "/profiles/" + s.id }

// compile compiles every profile of the tenant from the database, as the compiler reads it.
func (s *sb) compile() (failed []compiler.ProfileFault, problems []compiler.Reason) {
	s.t.Helper()
	profiles := 0
	_, found, err := s.db.Tenant(s.f.env.Ctx, s.tenant, func(in *compiler.TenantInput) *compiler.Output {
		// A profile is built only when something uses it: a window of no Endpoint uses one and binds nothing.
		for _, p := range in.Profiles {
			in.Windows = append(in.Windows, store.WindowRow{ProfileID: p.ID})
		}
		profiles = len(in.Profiles)
		out := compiler.CompileTenant(in, s.f.ck.now())
		failed, problems = out.Failed, out.Problems
		return out
	})
	if err != nil || !found || profiles == 0 {
		s.t.Fatalf("the tenant was not compiled: %d profiles, found %v, %v", profiles, found, err)
	}
	return failed, problems
}

func (s *sb) builds(what string) {
	s.t.Helper()
	failed, problems := s.compile()
	for _, f := range failed {
		s.t.Errorf("%s: saved, and the profile does not compile (%s %s)", what, f.Reason, f.Suffix)
	}
	if slices.Contains(problems, compiler.ReasonBlockPage) {
		s.t.Errorf("%s: saved, and the block page does not build", what)
	}
}

// ok is a request the save path must take; what it wrote must compile.
func (s *sb) ok(what, method, path string, body any) *resp {
	s.t.Helper()
	r := s.send(method, path, body)
	if r.Code < 200 || r.Code > 299 {
		s.t.Fatalf("%s: %d %s", what, r.Code, r.Body)
	}
	s.builds(what)
	return r
}

// either is a request the save path may take or refuse; whatever it takes must compile.
func (s *sb) either(what, method, path string, body any) bool {
	s.t.Helper()
	r := s.send(method, path, body)
	switch {
	case r.Code >= 200 && r.Code <= 299:
		s.builds(what)
		return true
	case r.Code >= 400 && r.Code < 500 && r.Code != 429:
		return false
	}
	s.t.Errorf("%s: %d %s", what, r.Code, r.Body)
	return false
}

// refused is a request the save path must refuse with 422 naming names, leaving a profile that compiles.
func (s *sb) refused(what, method, path string, body any, names string) {
	s.t.Helper()
	if r := s.send(method, path, body); r.Code != 422 || !strings.Contains(string(r.Body), names) {
		s.t.Errorf("%s: %d %s, want 422 naming %q", what, r.Code, r.Body, names)
	}
	s.builds(what)
}

func (s *sb) folder(name, kind, action string) string {
	s.t.Helper()
	body := map[string]any{"name": name, "kind": kind}
	if action != "" {
		body["action"] = action
	}
	var out struct{ ID uuid.UUID }
	s.ok("folder "+name, "POST", s.base()+"/folders", body).json(&out)
	return out.ID.String()
}

// rule adds one rule to a profile and returns its id.
func (s *sb) rule(profile, pattern string, more map[string]any) string {
	s.t.Helper()
	body := map[string]any{"patterns": []string{pattern}, "action": "block"}
	maps.Copy(body, more)
	s.ok("rule "+pattern, "POST", "/profiles/"+profile+"/rules", body)
	var id string
	s.f.env.Scan(s.t, `SELECT id::text FROM ctrlz.rules WHERE tenant_id = $1 AND profile_id = $2 AND rule_key = lower($3)`,
		[]any{s.tenant, profile, pattern}, &id)
	return id
}

// sbValue is one Redirect target, and whether the save path must take it (1), must refuse it (-1) or may do either (0).
type sbValue struct {
	name   string
	target map[string]any
	want   int
}

func sbValues(location string) []sbValue {
	ip := func(v4, v6 string) map[string]any {
		m := map[string]any{"kind": "ip"}
		if v4 != "" {
			m["ipv4"] = v4
		}
		if v6 != "" {
			m["ipv6"] = v6
		}
		return m
	}
	host := func(h string) map[string]any { return map[string]any{"kind": "host", "host": h} }
	l63 := strings.Repeat("a", 63)
	out := []sbValue{
		{"an IPv4 address", ip("192.0.2.1", ""), 1},
		{"the longest IPv6 address", ip("", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"), 1},
		{"both families", ip("192.0.2.2", "2001:db8::2"), 1},
		{"a mapped address", ip("", "::ffff:192.0.2.1"), -1},
		{"a mapped address in hex", ip("", "::ffff:c000:201"), -1},
		{"a mapped address beside IPv4", ip("192.0.2.3", "::ffff:192.0.2.3"), -1},
		{"the longest host", host(l63 + "." + l63 + "." + l63 + "." + strings.Repeat("b", 61)), 1},
		{"a host with underscores", host("_a-._b.example.com"), 0},
		{"a host in Unicode", host("bücher.example"), 0},
		{"auto", map[string]any{"kind": "auto"}, 0},
		{"random", map[string]any{"kind": "random"}, 0},
	}
	if location != "" {
		out = append(out, sbValue{"a location", map[string]any{"kind": "location", "location_id": location}, 0})
	}
	return out
}

// targets puts every boundary target into every place a request takes one.
func (s *sb) targets() {
	var set struct {
		Locations []struct{ ID uuid.UUID }
	}
	s.send("GET", s.base()+"/locations", nil).want(200, "").json(&set)
	location := ""
	if len(set.Locations) > 0 {
		location = set.Locations[0].ID.String()
	}
	upd := s.rule(s.id, "upd.example", nil)
	edit := s.rule(s.id, "edit.example", nil)
	into := s.folder("Into", "standard", "")
	n := 0
	next := func() int { n++; return n }
	with := func(m, target map[string]any) map[string]any {
		m["action"], m["target"] = "redirect", target
		return m
	}
	redirect := func(target map[string]any) map[string]any { return with(map[string]any{}, target) }
	newFolder := func(target map[string]any) map[string]any {
		return with(map[string]any{"name": fmt.Sprintf("nf%d", next()), "kind": "standard"}, target)
	}
	places := []struct {
		name string
		call func(target map[string]any) (method, path string, body any)
	}{
		{"createRules", func(t map[string]any) (string, string, any) {
			return "POST", s.base() + "/rules", with(map[string]any{"patterns": []string{fmt.Sprintf("t%d.example", next())}}, t)
		}},
		{"updateRule", func(t map[string]any) (string, string, any) { return "PATCH", s.base() + "/rules/" + upd, redirect(t) }},
		{"batchRules.set", func(t map[string]any) (string, string, any) {
			return "POST", s.base() + "/rules:batch", map[string]any{"op": "edit", "ids": []string{edit}, "set": redirect(t)}
		}},
		{"batchRules.new_folder", func(t map[string]any) (string, string, any) {
			id := s.rule(s.id, fmt.Sprintf("mv%d.example", next()), nil)
			return "POST", s.base() + "/rules:batch", map[string]any{"op": "move", "ids": []string{id}, "new_folder": newFolder(t)}
		}},
		{"transferRule.new_folder", func(t map[string]any) (string, string, any) {
			id := s.rule(s.id, fmt.Sprintf("tr%d.example", next()), nil)
			return "POST", s.base() + "/rules/" + id + ":transfer", map[string]any{"op": "move", "new_folder": newFolder(t)}
		}},
		{"createFolder", func(t map[string]any) (string, string, any) { return "POST", s.base() + "/folders", newFolder(t) }},
		{"updateFolder", func(t map[string]any) (string, string, any) {
			return "PATCH", s.base() + "/folders/" + into, redirect(t)
		}},
		{"setProfileService", func(t map[string]any) (string, string, any) {
			return "PUT", s.base() + "/services/youtube", with(map[string]any{"enabled": true}, t)
		}},
		{"batchProfileServices", func(t map[string]any) (string, string, any) {
			return "POST", s.base() + "/services:batch", with(map[string]any{"op": "set", "slugs": []string{"netflix"}, "enabled": true}, t)
		}},
		{"patchOptions.default_rule", func(t map[string]any) (string, string, any) {
			return "PATCH", s.base() + "/options", map[string]any{"default_rule": redirect(t)}
		}},
	}
	for _, v := range sbValues(location) {
		for _, p := range places {
			what := p.name + ": " + v.name
			method, path, body := p.call(v.target)
			switch v.want {
			case 1:
				s.ok(what, method, path, body)
			case -1:
				s.refused(what, method, path, body, "ipv6")
			default:
				s.either(what, method, path, body)
			}
		}
	}
	// What the item writes left is also what Export writes and Duplicate reads back.
	s.ok("duplicate the targets", "POST", s.base()+":duplicate", map[string]any{"name": "Targets copy"})
}

// patterns walks the forms of a rule's pattern: the shared parser's vectors and the longest names a rule can hold.
func (s *sb) patterns() {
	data, err := os.ReadFile("../../shared/vectors/tokens.json")
	if err != nil {
		s.t.Fatal(err)
	}
	var vectors struct {
		Cases []struct {
			Op    string `json:"op"`
			Input string `json:"input"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(data, &vectors); err != nil {
		s.t.Fatal(err)
	}
	taken := 0
	for _, c := range vectors.Cases {
		if c.Op != "rules_parse" {
			continue
		}
		r := s.send("POST", s.base()+"/rules", map[string]any{"patterns": []string{c.Input}, "action": "block"})
		if r.Code >= 500 || r.Code == 429 {
			s.t.Errorf("%q: %d %s", c.Input, r.Code, r.Body)
		}
		if r.Code == 201 {
			taken++
		}
	}
	if taken < 10 {
		s.t.Fatalf("only %d vectors were taken: the walk would prove little", taken)
	}
	s.builds("the parser's vectors")
	rules := s.base() + "/rules"
	add := func(p string) map[string]any { return map[string]any{"patterns": []string{p}, "action": "block"} }
	deep := strings.Repeat("a.", 126) + "a" // 127 labels, 253 bytes
	s.ok("127 labels", "POST", rules, add(deep))
	s.either("127 labels under a star", "POST", rules, add("*."+deep[4:]))
	s.either("a glob of many stars", "POST", rules, add("a*b*c*d*e.example.com"))
	s.either("a Unicode name", "POST", rules, add("*.bücher.example"))
	s.either("the same name in another spelling", "POST", rules, add(strings.ToUpper(deep)))
	id := s.rule(s.id, "short.example", nil)
	s.either("a rule renamed to a long glob", "PATCH", rules+"/"+id, map[string]any{"pattern": "x*." + deep[:199]})
}

// suffix walks every path that adds, renames or switches on a wildcard rule into a full suffix.
func (s *sb) suffix() {
	const field = "max_wildcards_per_suffix"
	var full []string
	for i := range 64 {
		full = append(full, fmt.Sprintf("w%d*.full.example", i))
	}
	rules := s.base() + "/rules"
	s.ok("64 rules of one suffix", "POST", rules, map[string]any{"patterns": full, "action": "block"})
	s.refused("a 65th", "POST", rules, map[string]any{"patterns": []string{"x*.full.example"}, "action": "block"}, field)
	off := s.rule(s.id, "y*.full.example", map[string]any{"enabled": false})
	s.refused("a 65th switched on", "PATCH", rules+"/"+off, map[string]any{"enabled": true}, field)
	s.refused("a 65th switched on by a batch", "POST", s.base()+"/rules:batch", map[string]any{"op": "enable", "ids": []string{off}}, field)
	plain := s.rule(s.id, "plain.example", nil)
	s.refused("a rule renamed into the suffix", "PATCH", rules+"/"+plain, map[string]any{"pattern": "z*.full.example"}, field)

	other := s.profile("Other")
	q := s.rule(other, "q*.full.example", nil)
	for _, op := range []string{"copy", "move"} {
		body := map[string]any{"op": op, "ids": []string{q}, "dest_profile_id": s.id, "dest_root": true}
		s.refused("batch "+op, "POST", "/profiles/"+other+"/rules:batch", body, field)
		delete(body, "ids")
		s.refused("transfer "+op, "POST", "/profiles/"+other+"/rules/"+q+":transfer", body, field)
	}
	folder := s.folder("Up", "standard", "")
	doc := `{"format":"ctrlz-rules","version":1,"rules":[{"pattern":"u*.full.example","action":"block"}]}`
	s.refused("upload", "POST", s.base()+"/folders/"+folder+":upload", map[string]any{"document": b64(doc)}, field)
	// An upsert that switches a rule of the folder on: an update of an Upload, not an insert.
	s.rule(s.id, "v*.full.example", map[string]any{"enabled": false, "folder_id": folder})
	on := `{"format":"ctrlz-rules","version":1,"rules":[{"pattern":"v*.full.example","action":"block"}]}`
	s.refused("upsert", "POST", s.base()+"/folders/"+folder+":upload", map[string]any{"document": b64(on), "mode": "upsert"}, field)
	var rows []string
	for i := range 65 {
		rows = append(rows, fmt.Sprintf(`{"pattern":"i%d*.other.example","action":"block"}`, i))
	}
	imp := `{"format":"ctrlz-profile","version":1,"kind":"custom","name":"Over","rules":[` + strings.Join(rows, ",") + `]}`
	s.refused("import", "POST", "/profiles:import", map[string]any{"document": b64(imp)}, field)
	s.ok("duplicate of a full suffix", "POST", s.base()+":duplicate", map[string]any{"name": "Full copy"})
	s.ok("a rule that stays off", "POST", s.base()+"/rules:batch", map[string]any{"op": "disable", "ids": []string{off}})
}

// folders walks the Folder Rule and the rules that inherit it.
func (s *sb) folders() {
	f := s.folder("Inherited", "standard", "block")
	id := s.rule(s.id, "inh.example", map[string]any{"action": "inherit", "folder_id": f})
	s.either("the Folder Rule cleared under an inheriting rule", "PATCH", s.base()+"/folders/"+f, map[string]any{"clear": []string{"action"}})
	s.either("an inheriting rule moved to the root", "POST", s.base()+"/rules:batch", map[string]any{"op": "move", "ids": []string{id}, "dest_root": true})
	quiet := s.folder("Quiet", "do_not_log", "")
	s.either("an inheriting rule into a folder with no Folder Rule", "POST", s.base()+"/rules/"+id+":transfer",
		map[string]any{"op": "move", "dest_folder_id": quiet})
	rules := s.base() + "/rules"
	s.either("inherit with no folder", "POST", rules, map[string]any{"patterns": []string{"loose.example"}, "action": "inherit"})
	s.either("inherit in a do_not_log folder", "POST", rules, map[string]any{"patterns": []string{"q.example"}, "action": "inherit", "folder_id": quiet})
	s.ok("a rule of a do_not_log folder", "POST", rules, map[string]any{"patterns": []string{"qq.example"}, "action": "bypass", "folder_id": quiet})
	s.ok("the folder deleted with its rules", "DELETE", s.base()+"/folders/"+f, nil)
}

// expiry walks every way a request sets or clears a rule's expiry.
func (s *sb) expiry() {
	at := func(d time.Duration) string { return s.f.ck.now().Add(d).UTC().Format(time.RFC3339) }
	rules := s.base() + "/rules"
	for i, in := range []string{"1h", "1d", "1w", "1m"} {
		s.ok("expires_in "+in, "POST", rules, map[string]any{"patterns": []string{fmt.Sprintf("in%d.example", i)}, "action": "block", "expires_in": in})
	}
	id := s.rule(s.id, "at.example", map[string]any{"expires_at": at(360 * 24 * time.Hour)})
	s.refused("an expiry of 1970", "POST", rules, map[string]any{"patterns": []string{"old.example"}, "action": "block",
		"expires_at": "1970-01-01T00:00:00Z"}, "expires_at")
	s.ok("expires_at changed", "PATCH", rules+"/"+id, map[string]any{"expires_at": at(time.Hour)})
	s.ok("expires_in changed", "PATCH", rules+"/"+id, map[string]any{"expires_in": "1d"})
	s.ok("expiry cleared", "PATCH", rules+"/"+id, map[string]any{"clear": []string{"expires"}})
	batch := s.base() + "/rules:batch"
	s.ok("batch expires_at", "POST", batch, map[string]any{"op": "edit", "ids": []string{id}, "set": map[string]any{"expires_at": at(time.Hour)}})
	s.ok("batch expires_in", "POST", batch, map[string]any{"op": "edit", "ids": []string{id}, "set": map[string]any{"expires_in": "1w"}})
	s.ok("batch clear", "POST", batch, map[string]any{"op": "edit", "ids": []string{id}, "clear": []string{"expires"}})
}

// options walks every option of a profile at the ends of its range.
func (s *sb) options() {
	path := s.base() + "/options"
	for _, v := range []bool{true, false} {
		s.ok(fmt.Sprintf("every switch %v", v), "PATCH", path, map[string]any{"block_exfiltration": v, "rebind_protection": v, "disable_dnssec": v,
			"dns64": v, "cname_flattening": v, "safe_search": v, "restricted_youtube": v})
	}
	for _, ttl := range []int{1, 86400} {
		s.ok(fmt.Sprintf("every TTL %d", ttl), "PATCH", path, map[string]any{"block_ttl": ttl, "redirect_ttl": ttl, "bypass_ttl": ttl})
	}
	for _, ttl := range []int{0, 86401} {
		s.either(fmt.Sprintf("TTL %d", ttl), "PATCH", path, map[string]any{"block_ttl": ttl})
	}
	families := func(mode, v4, v6 string) map[string]any {
		m := map[string]any{"mode": mode}
		if v4 != "" {
			m["v4"] = v4
		}
		if v6 != "" {
			m["v6"] = v6
		}
		return m
	}
	block := func(mode, v4, v6 string) map[string]any {
		return map[string]any{"block_response": families(mode, v4, v6)}
	}
	for _, mode := range []string{"zero", "nxdomain", "refused", "branded"} {
		s.ok("block response "+mode, "PATCH", path, block(mode, "", ""))
	}
	s.ok("a custom answer", "PATCH", path, block("custom", "255.255.255.255", "2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"))
	s.either("a custom answer of one family", "PATCH", path, block("custom", "", "2001:db8::1"))
	s.refused("a mapped custom answer", "PATCH", path, block("custom", "", "::ffff:192.0.2.1"), "v6")
	ecs := func(mode, v4, v6 string) map[string]any { return map[string]any{"ecs": families(mode, v4, v6)} }
	for _, mode := range []string{"none", "auto"} {
		s.ok("ECS "+mode, "PATCH", path, ecs(mode, "", ""))
	}
	for _, c := range [][2]string{{"192.0.2.7/32", "2001:db8::1/128"}, {"0.0.0.0/0", "::/0"}, {"192.0.2.7/24", "2001:db8::1/48"},
		{"192.0.2.0/24", ""}, {"", "2001:DB8::/32"}} {
		s.either("custom ECS "+c[0]+" "+c[1], "PATCH", path, ecs("custom", c[0], c[1]))
	}
	s.refused("a mapped ECS subnet", "PATCH", path, ecs("custom", "", "::ffff:192.0.2.0/120"), "v6")
	s.ok("every option cleared", "PATCH", path, map[string]any{"clear": []string{"default_rule", "block_exfiltration", "rebind_protection",
		"disable_dnssec", "block_ttl", "redirect_ttl", "bypass_ttl", "block_response", "ecs", "dns64", "cname_flattening", "safe_search",
		"restricted_youtube"}})
}

// blockPage walks the page at the ends of its texts: it is a blob of its own, bound by a branded profile.
func (s *sb) blockPage() {
	s.ok("branded", "PATCH", s.base()+"/options", map[string]any{"block_response": map[string]any{"mode": "branded"}})
	long := func(n int) string { return strings.Repeat("ض", n) }
	for _, mode := range []string{"none", "default"} {
		s.either("page "+mode, "PUT", s.base()+"/block-page", map[string]any{"title": long(120), "message": long(2000), "unblock_mode": mode})
	}
	s.either("page custom", "PUT", s.base()+"/block-page", map[string]any{"title": "t", "message": "m", "unblock_mode": "custom",
		"unblock_url": "https://example.test/" + strings.Repeat("a", 2027)})
}

// filters switches on every filter of the catalogue in every mode it has, and with none named.
func (s *sb) filters() {
	var cat struct {
		Filters []struct {
			ID    string
			Modes []struct{ Mode string }
		}
	}
	s.send("GET", "/catalog/filters", nil).want(200, "").json(&cat)
	taken := 0
	for _, f := range cat.Filters {
		path := s.base() + "/filters/" + f.ID
		if s.either(f.ID+" with no mode", "PUT", path, map[string]any{"enabled": true}) {
			taken++
		}
		for _, m := range f.Modes {
			s.either(f.ID+" "+m.Mode, "PUT", path, map[string]any{"enabled": true, "mode": m.Mode})
		}
		s.either(f.ID+" off", "PUT", path, map[string]any{"enabled": false})
	}
	if taken == 0 {
		s.t.Fatalf("no filter of %d was taken: the walk proved nothing", len(cat.Filters))
	}
}

// services switches on every service of the catalogue with every action.
func (s *sb) services() {
	var cat struct {
		Services []struct{ Slug string }
	}
	s.send("GET", "/catalog/services", nil).want(200, "").json(&cat)
	if len(cat.Services) == 0 {
		s.t.Fatal("no service in the catalogue")
	}
	var slugs []string
	for _, v := range cat.Services {
		slugs = append(slugs, v.Slug)
	}
	batch := s.base() + "/services:batch"
	for _, action := range []string{"block", "bypass"} {
		s.ok("every service "+action, "POST", batch, map[string]any{"op": "set", "slugs": slugs, "enabled": true, "action": action})
	}
	s.either("every service redirected", "POST", batch, map[string]any{"op": "set", "slugs": slugs, "enabled": true,
		"action": "redirect", "target": map[string]any{"kind": "auto"}})
	one := s.base() + "/services/youtube"
	for _, action := range []string{"block", "bypass"} {
		s.ok("one service "+action, "PUT", one, map[string]any{"enabled": true, "action": action})
	}
	s.ok("one service off", "PUT", one, map[string]any{"enabled": false, "action": "block"})
}

// profiles walks the writes that make or switch off a whole profile.
func (s *sb) profiles() {
	for i, kind := range []string{"custom", "developer", "gaming", "kids", "privacy", "productivity", "vpn_replacement"} {
		s.ok("a profile of kind "+kind, "POST", "/profiles", map[string]any{"name": fmt.Sprintf("k%d", i), "kind": kind})
	}
	path := s.base() + "/disabled"
	for _, d := range []string{"5m", "1h", "1d"} {
		s.ok("disabled for "+d, "PUT", path, map[string]any{"for": d})
	}
	s.either("disabled far ahead", "PUT", path, map[string]any{"until": "9999-12-31T23:59:59Z"})
	s.either("disabled until 1970", "PUT", path, map[string]any{"until": "1970-01-01T00:00:00Z"})
	s.ok("enabled", "DELETE", path, nil)
}

// documents walks the values a file carries that no item write does: the key form of a location and the same boundaries.
func (s *sb) documents() {
	rule := func(pattern, target string) string {
		return `{"pattern":"` + pattern + `","action":"redirect","target":` + target + `}`
	}
	good := []string{
		rule("d4.example", `{"kind":"ip","ipv4":"192.0.2.1"}`),
		rule("d6.example", `{"kind":"ip","ipv6":"2001:db8::1"}`),
		rule("dl.example", `{"kind":"location","location":{"country":"DE","city":"Frankfurt"}}`),
		`{"pattern":"w*.doc.example","action":"block","enabled":false}`,
		`{"pattern":"e.example","action":"block","expires_at":"2001-01-01T00:00:00Z"}`,
	}
	doc := func(name string, rules ...string) map[string]any {
		return map[string]any{"document": b64(`{"format":"ctrlz-profile","version":1,"kind":"custom","name":"` + name + `","rules":[` +
			strings.Join(rules, ",") + `]}`)}
	}
	taken := 0
	for i, r := range good {
		if s.either("import "+r, "POST", "/profiles:import", doc(fmt.Sprintf("Doc %d", i), r)) {
			taken++
		}
	}
	if taken < 2 {
		s.t.Fatalf("%d documents were taken: the walk would prove little", taken)
	}
	mapped := `{"kind":"ip","ipv6":"::ffff:192.0.2.1"}`
	s.refused("import of a mapped address", "POST", "/profiles:import", doc("Mapped", rule("m.example", mapped)), "ipv6")
	folder := s.folder("Docs", "standard", "")
	upload := s.base() + "/folders/" + folder + ":upload"
	file := func(rules ...string) map[string]any {
		return map[string]any{"document": b64(`{"format":"ctrlz-rules","version":1,"rules":[` + strings.Join(rules, ",") + `]}`)}
	}
	for _, mode := range []string{"new_only", "upsert"} {
		body := file(good[0], good[1])
		body["mode"] = mode
		s.ok("upload "+mode, "POST", upload, body)
	}
	s.refused("upload of a mapped address", "POST", upload, file(rule("um.example", mapped)), "ipv6")
}

// stored is what an older save path took and the tables still hold: each must compile again, or the upgrade leaves the profile
// frozen for good.
func (s *sb) stored() {
	redirect := s.rule(s.id, "m.example", nil)
	s.f.env.Exec(s.t, `UPDATE ctrlz.rules SET action = 'redirect', target_kind = 'ip', target_ipv6 = '::ffff:192.0.2.1' WHERE id = $1`, redirect)
	old := s.rule(s.id, "old.example", nil)
	s.f.env.Exec(s.t, `UPDATE ctrlz.rules SET expires_at = '1970-01-01T00:00:00Z' WHERE id = $1`, old)
	s.f.env.Exec(s.t, `INSERT INTO ctrlz.profile_options (tenant_id, profile_id, block_response, block_custom_v6, ecs_mode, ecs_v6)
		VALUES ($1, $2, 'custom', '::ffff:192.0.2.9', 'custom', '::ffff:198.51.100.0/120')
		ON CONFLICT (tenant_id, profile_id) DO UPDATE SET block_response = 'custom', block_custom_v6 = excluded.block_custom_v6,
		ecs_mode = 'custom', ecs_v6 = excluded.ecs_v6`, s.tenant, s.id)
	folder := s.folder("Old", "standard", "block")
	s.f.env.Exec(s.t, `UPDATE ctrlz.rule_folders SET action = 'redirect', target_kind = 'ip', target_ipv6 = '::ffff:192.0.2.2' WHERE id = $1`, folder)
	s.ok("a service", "PUT", s.base()+"/services/youtube", map[string]any{"enabled": true, "action": "block"})
	s.f.env.Exec(s.t, `UPDATE ctrlz.profile_services SET action = 'redirect', target_kind = 'ip', target_ipv6 = '::ffff:192.0.2.3'
		WHERE tenant_id = $1 AND profile_id = $2`, s.tenant, s.id)
	s.f.env.Exec(s.t, `UPDATE ctrlz.profile_options SET default_action = 'redirect', default_target_kind = 'ip',
		default_target_ipv6 = '::ffff:c000:204' WHERE tenant_id = $1 AND profile_id = $2`, s.tenant, s.id)
	// A filter that gained modes after the row was written, and a key the parser would refuse today: no registrable domain
	// stands right of its star.
	s.f.env.Exec(s.t, `INSERT INTO ctrlz.profile_filters (tenant_id, profile_id, filter_id, mode, enabled)
		VALUES ($1, $2, 'ads-trackers', NULL, true)
		ON CONFLICT (tenant_id, profile_id, filter_id) DO UPDATE SET mode = NULL, enabled = true`, s.tenant, s.id)
	s.f.env.Exec(s.t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action) VALUES ($1, $2, 'x*.com', 'glob', 'block')`,
		s.tenant, s.id)
	s.builds("values stored before the save path refused them")
	var out struct {
		BlockResponse struct{ V4, V6 string } `json:"block_response"`
	}
	s.send("GET", s.base()+"/options", nil).want(200, "").json(&out)
	if out.BlockResponse.V4 != "192.0.2.9" || out.BlockResponse.V6 != "" {
		s.t.Errorf("a stored mapped answer reads as %+v, want its IPv4 address", out.BlockResponse)
	}
	// The walk can fail: rows written past the save path are reported.
	s.f.env.Exec(s.t, `INSERT INTO ctrlz.rules (tenant_id, profile_id, rule_key, match_kind, action)
		SELECT $1, $2, 'p' || n || '*.over.example', 'glob', 'block' FROM generate_series(1, 65) n`, s.tenant, s.id)
	if failed, _ := s.compile(); len(failed) != 1 || failed[0].Reason != compiler.ProfileWildcardSuffix || failed[0].Suffix != "over.example" {
		s.t.Errorf("65 rules of one suffix written past the save path: %+v", failed)
	}
}

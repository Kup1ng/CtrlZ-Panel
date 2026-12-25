package api

import (
	"bytes"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"maps"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	apidoc "github.com/Kup1ng/CtrlZ-Panel/api"
)

// The guard of savebuild_test.go. It reads only sources, so a new member of a request that marks a profile, or a new way to turn
// a profile down, fails here until somebody either walks it or says why it cannot keep a profile from the nodes.

// sbMembers says which case walks each member; a value that starts with "-" is why the member needs none.
func sbMembers() map[string]string {
	const (
		notCompiled = "-not compiled: a name or a note"
		selects     = "-picks which rules a batch writes; what is written is set by op and set, walked by suffix and targets"
	)
	m := map[string]string{
		"createProfile.name": notCompiled, "createProfile.kind": sbProfiles, "duplicateProfile.name": notCompiled,
		"disableProfile.for": sbProfiles, "disableProfile.until": sbProfiles,
		"importProfile.document": sbDocuments, "uploadFolderRules.document": sbDocuments, "uploadFolderRules.mode": sbDocuments,

		"createRules.patterns[]": sbPatterns, "createRules.action": sbTargets, "createRules.enabled": sbSuffix, "createRules.comment": notCompiled,
		"createRules.folder_id": sbFolders, "createRules.expires_at": sbExpiry, "createRules.expires_in": sbExpiry,
		"updateRule.pattern": sbSuffix, "updateRule.action": sbTargets, "updateRule.enabled": sbSuffix, "updateRule.comment": notCompiled,
		"updateRule.folder_id": sbFolders, "updateRule.expires_at": sbExpiry, "updateRule.expires_in": sbExpiry, "updateRule.clear[]": sbExpiry,

		"batchRules.op": sbSuffix, "batchRules.ids[]": sbSuffix, "batchRules.dest_profile_id": sbSuffix, "batchRules.dest_folder_id": sbFolders,
		"batchRules.dest_root": sbSuffix, "batchRules.selector.folder": selects, "batchRules.selector.q": selects,
		"batchRules.selector.status": selects, "batchRules.selector.action": selects, "batchRules.clear[]": sbExpiry,
		"batchRules.set.action": sbTargets, "batchRules.set.folder_id": sbFolders, "batchRules.set.comment": notCompiled,
		"batchRules.set.expires_at": sbExpiry, "batchRules.set.expires_in": sbExpiry,
		"batchRules.new_folder.name": notCompiled, "batchRules.new_folder.kind": sbFolders, "batchRules.new_folder.action": sbTargets,
		"transferRule.op": sbSuffix, "transferRule.dest_profile_id": sbSuffix, "transferRule.dest_folder_id": sbFolders,
		"transferRule.dest_root": sbSuffix, "transferRule.new_folder.name": notCompiled, "transferRule.new_folder.kind": sbFolders,
		"transferRule.new_folder.action": sbTargets,

		"createFolder.name": notCompiled, "createFolder.kind": sbFolders, "createFolder.action": sbTargets,
		"updateFolder.name": notCompiled, "updateFolder.action": sbTargets, "updateFolder.clear[]": sbFolders,

		"setProfileFilter.enabled": sbFilters, "setProfileFilter.mode": sbFilters,
		"setProfileService.enabled": sbServices, "setProfileService.action": sbServices,
		"batchProfileServices.op": sbServices, "batchProfileServices.slugs[]": sbServices, "batchProfileServices.enabled": sbServices,
		"batchProfileServices.action": sbServices,

		"patchOptions.default_rule.action": sbTargets, "patchOptions.clear[]": sbOptions,
		"patchOptions.block_response.mode": sbOptions, "patchOptions.block_response.v4": sbOptions, "patchOptions.block_response.v6": sbOptions,
		"patchOptions.ecs.mode": sbOptions, "patchOptions.ecs.v4": sbOptions, "patchOptions.ecs.v6": sbOptions,

		"putBlockPage.title": sbBlockPage, "putBlockPage.message": sbBlockPage, "putBlockPage.unblock_mode": sbBlockPage,
		"putBlockPage.unblock_url":       sbBlockPage,
		"putBlockPage.logo_asset_id":     "-the logo goes into the page blob, not the profile; a page too large falls back to the default one",
		"allowUnblockRequest.expires_in": "-an exact bypass rule written by CreateRules with its expiry shortcuts, walked by expiry",
	}
	for _, o := range []string{"block_exfiltration", "rebind_protection", "disable_dnssec", "dns64", "cname_flattening", "safe_search",
		"restricted_youtube", "block_ttl", "redirect_ttl", "bypass_ttl"} {
		m["patchOptions."+o] = sbOptions
	}
	for _, p := range []string{"createRules.target", "updateRule.target", "batchRules.set.target", "batchRules.new_folder.target",
		"transferRule.new_folder.target", "createFolder.target", "updateFolder.target", "setProfileService.target",
		"batchProfileServices.target", "patchOptions.default_rule.target"} {
		for _, k := range []string{"kind", "ipv4", "ipv6", "host", "location_id"} {
			m[p+"."+k] = sbTargets
		}
		for _, k := range []string{"country", "city", "label"} {
			m[p+".location."+k] = "-an item write reads location_id; the key form is a document's, walked by documents"
		}
	}
	return m
}

// Mutant: a member added to a request that marks a profile ships with no walk of its values.
func TestSaveBuildWalksEveryMember(t *testing.T) {
	members, cases := sbMembers(), sbCases()
	leaves := sbBodyLeaves(t)
	if len(leaves) < 100 {
		t.Fatalf("only %d members were read from the document", len(leaves))
	}
	for _, l := range leaves {
		c, ok := members[l]
		switch {
		case !ok:
			t.Errorf("%s: a member of a request that marks a profile, with no save and build case and no reason", l)
		case !strings.HasPrefix(c, "-") && cases[c] == nil:
			t.Errorf("%s names the case %q, which does not exist", l, c)
		}
	}
	for m := range members {
		if !slices.Contains(leaves, m) {
			t.Errorf("%s is listed and is no member of a request that marks a profile", m)
		}
	}
}

// sbRefusal is how often a refusal appears, and the case that walks it or why it cannot be reached.
type sbRefusal struct {
	n  int
	by string
}

func sbRefusals() map[string]sbRefusal {
	const (
		closedSet = "-a column with a CHECK over the closed set"
		foreign   = "-a foreign key to the table the compiler's map is read from"
	)
	return map[string]sbRefusal{
		`profile.go CompileProfile | err = optionsOf(p.Options, &spec.Options); err != nil | fail(ProfileOptions)`:                                                                           {1, sbOptions},
		`profile.go CompileProfile | spec.Default, spec.DefaultTarget, err = actionOf(p.Options.DefaultAction, &p.Options.DefaultTarget, m, p.Locs.set()); err != nil | fail(ProfileTarget)`: {1, sbTargets},
		`profile.go CompileProfile | r.FolderID != uuid.Nil && !inFolder | fail(ProfileRule)`:                                                                                                {1, "-a rule's folder is a foreign key of its profile, deleted with it"},
		`profile.go CompileProfile | !inFolder || folder.Action == "" | fail(ProfileRule)`:                                                                                                   {1, sbFolders},
		`profile.go CompileProfile | err != nil || pat.Kind.String() != r.MatchKind || pat.Negated != r.Negated | fail(ProfileRule)`:                                                         {1, sbPatterns},
		`profile.go CompileProfile | act == "redirect" | fail(ProfileTarget)`:                                                                                                                {1, sbTargets},
		`profile.go CompileProfile | err != nil || a == blob.ActNone | fail(ProfileRule)`:                                                                                                    {1, closedSet},
		`profile.go CompileProfile | !ok | fail(ProfileService)`:                                                                                                                             {1, foreign},
		`profile.go CompileProfile | err != nil || a == blob.ActNone | fail(ProfileService)`:                                                                                                 {1, sbServices},
		`profile.go CompileProfile | !ok | fail(ProfileFilter)`:                                                                                                                              {2, sbFilters},
		`profile.go CompileProfile | suffix, over := overfullSuffix(spec.Rules); over | CompileError{Reason: ProfileWildcardSuffix, Suffix: suffix}`:                                         {1, sbSuffix},
		`profile.go CompileProfile | err != nil | fail(ProfileInternal)`:                                                                                                                     {2, "-blob.Build and blob.Open, whose own refusals are listed below"},
		`profile.go actionOf | "action"`:         {1, closedSet},
		`profile.go targetOf | !ok | "location"`: {1, foreign},
		`profile.go targetOf | ts.V4, err = netip.ParseAddr(t.IPv4); err != nil || !ts.V4.Is4() | errAddr`:                   {1, sbTargets},
		`profile.go targetOf | ts.V6, err = netip.ParseAddr(t.IPv6); err != nil || !ts.V6.Is6() || ts.V6.Is4In6() | errAddr`: {1, sbTargets},
		`profile.go targetOf | "target kind"`:                            {1, closedSet},
		`profile.go optionsOf | err != nil || len(b) != 4 | errAddr`:     {1, sbOptions},
		`profile.go optionsOf | err != nil || len(b) != 16 | errAddr`:    {1, sbOptions},
		`profile.go optionsOf | default | "block_response"`:              {1, closedSet},
		`profile.go optionsOf | default | "ecs_mode"`:                    {1, closedSet},
		`profile.go ecsOf | err != nil || len(p.Addr) != size | errAddr`: {1, sbOptions},

		`build.go Build | _, err := Open(out); err != nil | "blob: builder produced an invalid blob: %w"`:                     {1, "-a builder defect; every case opens what it built"},
		`build.go build | k == "" || seen[k] | "blob: empty or duplicate rule_key %q"`:                                        {1, sbPatterns},
		`build.go build | set[i] == set[i-1] | "blob: duplicate location in a set"`:                                           {1, "-the set is drawn from distinct rows of the locations table"},
		`build.go build | !t.V4.Is4() | "blob: V4 is not an IPv4 address"`:                                                    {1, sbTargets},
		`build.go build | !t.V6.Is6() || t.V6.Is4In6() | "blob: V6 is not an IPv6 address"`:                                   {1, sbTargets},
		`build.go build | default | "blob: bad target kind %d"`:                                                               {1, closedSet},
		`build.go build | a < ActBlock || a > ActRedirect | "blob: bad action %d"`:                                            {1, closedSet},
		`build.go build | (a == ActRedirect) != (t != nil) | "blob: a target is required for Redirect and only for Redirect"`: {1, "-actionOf gives a target to Redirect alone"},
		`build.go build | err := chk(r.Action, r.Target); err != nil | "rule %q: %w"`:                                         {1, sbTargets},
		`build.go build | p.Labels > 255 || p.LitBytes > 0xFFFF | "rule %q: pattern too large"`:                               {1, sbPatterns},
		`build.go build | default | "rule %q: bad kind"`:                                                                      {1, closedSet},
		`build.go build | maxLabels > 127 | "blob: literal suffix deeper than 127 labels"`:                                    {1, sbPatterns},
		`build.go build | j-i > MaxBucket | "blob: %d wildcard rules share one suffix (max %d)"`:                              {1, sbSuffix},
		`build.go build | i > 0 && svcs[i-1].Wire == sv.Wire | "blob: service %d listed twice"`:                               {1, "-the primary key of profile_services"},
		`build.go build | err := chk(sv.Action, sv.Target); err != nil | "service %d: %w"`:                                    {1, sbServices},
		`build.go build | i > 0 && flts[i-1].FilterID == f.FilterID | "blob: filter %d listed twice"`:                         {1, "-the primary key of profile_filters"},
		`build.go build | err := chk(s.Default, s.DefaultTarget); err != nil | "default rule: %w"`:                            {1, sbTargets},
		`build.go build | s.DefaultTarget != nil | "blob: target on a null default rule"`:                                     {1, "-actionOf gives no target to no action"},
		`build.go build | pos > MaxSize | "blob: %d bytes exceeds the %d byte cap"`:                                           {1, "-10,000 rules of a profile are a few MiB, the cap is 64 MiB"},
	}
}

// Mutant: a new limit in the builder or the compiler ships with no check of it on the save path.
func TestSaveBuildCoversEveryRefusal(t *testing.T) {
	found := map[string]int{}
	for _, path := range []string{"../compiler/profile.go", "../../shared/blob/build.go"} {
		for _, r := range sbRefusalsOf(t, path) {
			found[path[strings.LastIndex(path, "/")+1:]+" "+r]++
		}
	}
	listed, cases := sbRefusals(), sbCases()
	for _, r := range slices.Sorted(maps.Keys(found)) {
		l, ok := listed[r]
		switch {
		case !ok:
			t.Errorf("a refusal with no save and build case and no reason: %q", r)
		case l.n != found[r]:
			t.Errorf("%q appears %d times, listed %d: walk the new one or say why it cannot be reached", r, found[r], l.n)
		case !strings.HasPrefix(l.by, "-") && cases[l.by] == nil:
			t.Errorf("%q names the case %q, which does not exist", r, l.by)
		}
	}
	for r := range listed {
		if found[r] == 0 {
			t.Errorf("listed and not in the source: %q", r)
		}
	}
}

// sbRefusalsOf is every place a source file turns a profile down: a return of a new error, of fail(...), of a *CompileError or
// of errAddr, named by its function, the condition around it and the error.
func sbRefusalsOf(t *testing.T, path string) []string {
	t.Helper()
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	text := func(n any) string {
		var b bytes.Buffer
		if err := printer.Fprint(&b, fset, n); err != nil {
			t.Fatal(err)
		}
		return strings.Join(strings.Fields(b.String()), " ")
	}
	refusal := func(e ast.Expr) (string, bool) {
		switch x := e.(type) {
		case *ast.CallExpr:
			switch text(x.Fun) {
			case "errors.New", "fmt.Errorf":
				return text(x.Args[0]), true
			case "fail":
				return text(x), true
			}
		case *ast.UnaryExpr:
			if lit, ok := x.X.(*ast.CompositeLit); ok && text(lit.Type) == "CompileError" {
				return text(lit), true
			}
		case *ast.Ident:
			if x.Name == "errAddr" {
				return x.Name, true
			}
		}
		return "", false
	}
	var out []string
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok {
			continue
		}
		var walk func(n ast.Node, cond string)
		walk = func(n ast.Node, cond string) {
			ast.Inspect(n, func(n ast.Node) bool {
				switch x := n.(type) {
				case *ast.IfStmt:
					c := text(x.Cond)
					if x.Init != nil {
						c = text(x.Init) + "; " + c
					}
					walk(x.Body, c)
					if x.Else != nil {
						walk(x.Else, "not "+c)
					}
					return false
				case *ast.CaseClause:
					var list []string
					for _, e := range x.List {
						list = append(list, text(e))
					}
					c := "default"
					if len(list) > 0 {
						c = "case " + strings.Join(list, ", ")
					}
					for _, s := range x.Body {
						walk(s, c)
					}
					return false
				case *ast.ReturnStmt:
					for _, r := range x.Results {
						if what, ok := refusal(r); ok {
							prefix := fn.Name.Name + " | "
							if cond != "" {
								prefix += cond + " | "
							}
							out = append(out, prefix+what)
						}
					}
				}
				return true
			})
		}
		walk(fn.Body, "")
	}
	return out
}

// sbBodyLeaves is every leaf member of the request body of every operation that marks a profile (x-ctrlz-outbox), as
// "operationId.member[].member".
func sbBodyLeaves(t *testing.T) []string {
	t.Helper()
	var doc map[string]any
	if err := yaml.Unmarshal(apidoc.Tenant(), &doc); err != nil {
		t.Fatal(err)
	}
	obj := func(v any) map[string]any { m, _ := v.(map[string]any); return m }
	resolve := func(n map[string]any) map[string]any {
		for {
			ref, ok := n["$ref"].(string)
			if !ok {
				return n
			}
			n = doc
			for _, part := range strings.Split(strings.TrimPrefix(ref, "#/"), "/") {
				n = obj(n[part])
			}
			if n == nil {
				t.Fatalf("$ref %s leads nowhere", ref)
			}
		}
	}
	out := map[string]bool{}
	var walk func(prefix string, n map[string]any, depth int)
	walk = func(prefix string, n map[string]any, depth int) {
		if depth > 20 {
			t.Fatalf("%s: the schema nests without end", prefix)
		}
		n = resolve(n)
		branches := false
		for _, k := range []string{"allOf", "oneOf", "anyOf"} {
			list, _ := n[k].([]any)
			for _, b := range list {
				if m := resolve(obj(b)); m["type"] != "null" {
					walk(prefix, m, depth+1)
					branches = true
				}
			}
		}
		if props := obj(n["properties"]); props != nil {
			for name, p := range props {
				walk(prefix+"."+name, obj(p), depth+1)
			}
			return
		}
		if items := obj(n["items"]); items != nil {
			walk(prefix+"[]", items, depth+1)
			return
		}
		if !branches {
			out[prefix] = true
		}
	}
	for _, item := range obj(doc["paths"]) {
		for _, raw := range obj(item) {
			op := obj(raw)
			outbox, _ := op["x-ctrlz-outbox"].(string)
			if !strings.Contains(outbox, "profile") {
				continue
			}
			id, _ := op["operationId"].(string)
			for _, media := range obj(resolve(obj(op["requestBody"]))["content"]) {
				walk(id, obj(obj(media)["schema"]), 0)
			}
		}
	}
	return slices.Sorted(maps.Keys(out))
}

package vmlab

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// labCall is one request a script of the lab makes: METHOD PATH after api, api_ok or api_send, or after bp_api and bp_ok of
// steps-blockpage.sh, which take the number of the customer first.
var labCall = regexp.MustCompile(`\b(?:api(?:_ok|_send)?|bp_(?:api|ok) (?:"\$\w+"|\$\w+|\d+)) (GET|POST|PUT|PATCH|DELETE) ("(?:[^"$]|\$\{?\w+\}?|\$\([^()]*\))*"|/[^\s)|]*)`)

// labRequest is a request of firstcatlib.sh's fc_request, which posts the path it is given: the path is read where it is
// called, since inside the function it is only "$1".
var labRequest = regexp.MustCompile(`\bfc_request ("(?:[^"$]|\$\{?\w+\}?|\$\([^()]*\))*"|/[^\s)|]*)`)

// labValue is a value the shell puts into a path.
var labValue = regexp.MustCompile(`\$\([^()]*\)|\$\{?\w+\}?`)

type labOp struct {
	StepUp string `yaml:"x-ctrlz-step-up"`
}

// labOps reads the operations of one API document as "METHOD /path/{}".
func labOps(t *testing.T, doc string) map[string]labOp {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", "api", doc))
	if err != nil {
		t.Fatal(err)
	}
	var d struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(b, &d); err != nil {
		t.Fatal(err)
	}
	ops := map[string]labOp{}
	for p, methods := range d.Paths {
		for m, n := range methods {
			switch m {
			case "get", "post", "put", "patch", "delete":
				var op labOp
				if err := n.Decode(&op); err != nil {
					t.Fatalf("%s %s: %v", m, p, err)
				}
				ops[strings.ToUpper(m)+" "+regexp.MustCompile(`\{[^}]*\}`).ReplaceAllString(p, "{}")] = op
			}
		}
	}
	return ops
}

// labFind is the operation a request names: the path as written, or else one of the document's templates, where a {x} takes
// one literal segment, as /catalog/sources/base/revisions names /catalog/sources/{id}/revisions.
func labFind(ops map[string]labOp, key string) (labOp, bool) {
	if op, ok := ops[key]; ok {
		return op, true
	}
	want := strings.Split(key, "/")
	for k, op := range ops {
		got := strings.Split(k, "/")
		if len(got) != len(want) {
			continue
		}
		match := true
		for i, seg := range got {
			// {} stands for a whole segment, or for what is before a verb such as :accept.
			rest, templated := strings.CutPrefix(seg, "{}")
			v, ok := strings.CutSuffix(want[i], rest)
			if seg != want[i] && !(templated && ok && v != "" && !strings.Contains(v, ":")) {
				match = false
				break
			}
		}
		if match {
			return op, true
		}
	}
	return labOp{}, false
}

// Catches: a template that takes more than one segment or swallows a verb, which would let a renamed path through.
func TestLabFindTakesOneSegmentForATemplate(t *testing.T) {
	ops := map[string]labOp{"GET /a/{}/revisions": {}, "POST /a/{}:accept": {}, "PUT /a/{}": {}}
	for key, want := range map[string]bool{
		"GET /a/base/revisions": true, "GET /a/{}/revisions": true, "POST /a/{}:accept": true, "PUT /a/no-redirect": true,
		"GET /a/b/c/revisions": false, "GET /a//revisions": false, "GET /a/base/revision": false, "POST /a/{}:reject": false,
		"PUT /a/{}:reject": false, "DELETE /a/x": false, "POST {}": false,
	} {
		if _, ok := labFind(ops, key); ok != want {
			t.Errorf("%s was found=%v, want %v", key, ok, want)
		}
	}
}

// TestEveryRequestOfTheLabIsOneTheAPITakes: each request a step makes names an operation of the admin's or the customer's
// document, and one that asks for a step-up token every time (p1-auth 3.5a) is made with a token. A mistake here costs a run
// of the lab: 20 minutes to the first refused request. Catches: a path that was renamed, and a change such as
// PUT /settings/domain made with the open two hour window alone, which the panel refuses.
func TestEveryRequestOfTheLabIsOneTheAPITakes(t *testing.T) {
	admin, user := labOps(t, "admin-openapi.yaml"), labOps(t, "openapi.yaml")
	files, err := filepath.Glob(filepath.Join(scriptDir(t), "*.sh"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no script of the lab was found: %v", err)
	}
	calls, tokens, requests := 0, 0, 0
	for _, f := range files {
		lines := strings.Split(readScript(t, filepath.Base(f)), "\n")
		for i, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			read := labLine(l)
			found := labCall.FindAllStringSubmatch(read, -1)
			for _, m := range labRequest.FindAllStringSubmatch(read, -1) {
				found = append(found, []string{m[0], "POST", m[1]})
				requests++
			}
			for _, m := range found {
				// fc_request's own post of the path it was given.
				if filepath.Base(f) == "firstcatlib.sh" && m[1] == "POST" && m[2] == `"$1"` {
					continue
				}
				path, _, _ := strings.Cut(strings.Trim(m[2], `"`), "?")
				key := m[1] + " " + labValue.ReplaceAllString(path, "{}")
				op, ok := labFind(admin, key)
				if !ok {
					op, ok = labFind(user, key)
				}
				if !ok {
					t.Errorf("%s:%d: no operation %q in either document", filepath.Base(f), i+1, key)
					continue
				}
				calls++
				if op.StepUp != "each" {
					continue
				}
				before := strings.Join(lines[max(0, i-2):i], "\n")
				// The live one-time password opened this session a line earlier: the one change of a password that needs no token.
				if key == "POST /account/password" && (strings.Contains(before, "/auth/login/password") || strings.Contains(before, `fault_login "$i" "$otp"`)) {
					continue
				}
				if !strings.Contains(before, "api_stepup ") {
					t.Errorf("%s:%d: %s asks for a step-up token every time, and none is sent", filepath.Base(f), i+1, key)
				}
				tokens++
			}
		}
	}
	if calls < 60 || tokens < 4 || requests < 3 {
		t.Errorf("%d requests, %d with a token and %d of fc_request were read: the pattern does not see the lab's calls",
			calls, tokens, requests)
	}
}

// labLine is a script's line with the quotes inside $(...) taken out, which would end the quoted path for the pattern.
func labLine(l string) string {
	return regexp.MustCompile(`\$\((state_get) "([^"]*)"\)`).ReplaceAllString(l, "$$($1 $2)")
}

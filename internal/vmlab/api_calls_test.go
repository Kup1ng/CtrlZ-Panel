package vmlab

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// labCall is one request a script of the lab makes: METHOD PATH after api, api_ok or api_send.
var labCall = regexp.MustCompile(`\bapi(?:_ok|_send)? (GET|POST|PUT|PATCH|DELETE) ("(?:[^"$]|\$\{?\w+\}?|\$\([^()]*\))*"|/[^\s)|]*)`)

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
	calls, tokens := 0, 0
	for _, f := range files {
		lines := strings.Split(readScript(t, filepath.Base(f)), "\n")
		for i, l := range lines {
			if strings.HasPrefix(strings.TrimSpace(l), "#") {
				continue
			}
			// The quotes inside $(...) would end the quoted path for the pattern.
			for _, m := range labCall.FindAllStringSubmatch(regexp.MustCompile(`\$\((state_get) "([^"]*)"\)`).ReplaceAllString(l, "$$($1 $2)"), -1) {
				path, _, _ := strings.Cut(strings.Trim(m[2], `"`), "?")
				key := m[1] + " " + labValue.ReplaceAllString(path, "{}")
				op, ok := admin[key]
				if !ok {
					op, ok = user[key]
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
	if calls < 60 || tokens < 4 {
		t.Errorf("%d requests and %d with a token were read: the pattern does not see the lab's calls", calls, tokens)
	}
}

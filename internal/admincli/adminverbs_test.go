package admincli_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admincli"
)

// The host verbs of the console (p7-admin-ops 10.10, lane ADMINVERBS). The script reads the exit codes 10 and 11 and never the words, the
// text of every command names the host form, and `sms pending` prints a template only for a hint that is safe to paste.

// TestAStoreErrorOfTheResetIsExit1NotNoSuchAdmin holds the sentinel rule of 10.10.3: errors.Join(err, "no such admin") used to make a
// database fault read as an unknown name, so install and the operator were told the admin does not exist.
func TestAStoreErrorOfTheResetIsExit1NotNoSuchAdmin(t *testing.T) {
	for _, cmd := range []string{"reset-password", "reset-totp"} {
		t.Run(cmd, func(t *testing.T) {
			r := newRig(t)
			r.readyAdmin()
			// A trigger that fails the UPDATE the definer function of AdminReset makes: a store error with a nil ok.
			r.env.Exec(t, `CREATE FUNCTION ctrlz.test_fail_reset() RETURNS trigger LANGUAGE plpgsql AS $$
			BEGIN RAISE EXCEPTION 'planted reset fault'; END $$`)
			r.env.Exec(t, `CREATE TRIGGER test_fail_reset BEFORE UPDATE ON ctrlz.admin_users
			  FOR EACH ROW EXECUTE FUNCTION ctrlz.test_fail_reset()`)
			code := r.run(cmd, "--user", "root")
			if code != admincli.ExitFail {
				t.Fatalf("%s exit %d, want 1: a store fault is not %d", cmd, code, admincli.ExitNoSuchAdmin)
			}
			if strings.Contains(r.errb.String(), "no such admin") {
				t.Fatalf("a database fault was reported as an unknown admin: %q", r.errb.String())
			}
		})
	}
}

// TestTheExitCodesOfTheThreeLookups is the two new codes at the process boundary.
func TestTheExitCodesOfTheThreeLookups(t *testing.T) {
	r := newRig(t)
	r.readyAdmin()
	for _, args := range [][]string{
		{"reset-password", "--user", "nobody"},
		{"reset-totp", "--user", "nobody"},
		{"unlock", "--user", "nobody"},
	} {
		r.out.Reset()
		r.errb.Reset()
		if code := r.run(args...); code != admincli.ExitNoSuchAdmin {
			t.Errorf("%v: exit %d, want %d", args, code, admincli.ExitNoSuchAdmin)
		}
	}
	if code := r.run("bootstrap", "--username", "again"); code != admincli.ExitAdminExists {
		t.Errorf("bootstrap over an admin: exit %d, want %d", code, admincli.ExitAdminExists)
	}
}

// TestSMSPendingTemplateIsSafeToPaste: the listing line quotes the hint with %q, the template line single-quotes it, and a hint with
// a rune that cannot be typed safely gets no template (10.10.3).
func TestSMSPendingTemplateIsSafeToPaste(t *testing.T) {
	typeable := map[string]string{
		"$(w)": `--hint '$(w)' `,
		"`w`":  "--hint '`w`' ",
		"it's": `--hint 'it'\''s' `,
		"a b":  `--hint 'a b' `,
		"-ab":  `--hint '-ab' `,
	}
	for hint, want := range typeable {
		t.Run("typeable "+strconv.Quote(hint), func(t *testing.T) {
			r := newRig(t)
			r.readyAdmin()
			plantPending(t, r, hint)
			if code := r.run("sms", "pending"); code != 0 {
				t.Fatalf("exit %d: %q", code, r.errb.String())
			}
			out := r.out.String()
			if !strings.Contains(out, "hint "+strconv.Quote(hint)) {
				t.Errorf("the listing line does not hold the %%q form of the hint: %q", out)
			}
			if !strings.Contains(out, "sudo ctrlz admin sms confirm sms_ir "+want) {
				t.Errorf("the template line does not single-quote the hint: %q", out)
			}
			if !strings.Contains(out, "sudo ctrlz admin sms discard sms_ir") {
				t.Errorf("no discard line: %q", out)
			}
			if strings.Contains(out, "ctrlz-admin") {
				t.Errorf("a line names the in-container program: %q", out)
			}
		})
	}
	// U+009B is a C1 control (a CSI that a terminal runs), U+202E a bidi override, U+200B a zero-width mark.
	for _, hint := range []string{"12\u009b8m", "12\u202e34", "12\u200b34"} {
		t.Run("untypeable "+strconv.QuoteToASCII(hint), func(t *testing.T) {
			r := newRig(t)
			r.readyAdmin()
			plantPending(t, r, hint)
			if code := r.run("sms", "pending"); code != 0 {
				t.Fatalf("exit %d: %q", code, r.errb.String())
			}
			out := r.out.String()
			for _, raw := range []string{"\u009b", "\u202e", "\u200b"} {
				if strings.Contains(out, raw) {
					t.Errorf("a raw %U reached the terminal: %q", []rune(raw)[0], out)
				}
			}
			// The listing line holds the escaped form and the "staged" line still follows it.
			lines := strings.Split(out, "\n")
			if len(lines) < 2 || !strings.Contains(lines[0], `\u`) || !strings.HasPrefix(strings.TrimSpace(lines[1]), "staged") {
				t.Errorf("the staged line does not follow the listing line: %q", out)
			}
			if strings.Contains(out, "sms confirm") {
				t.Errorf("a template was printed for a hint that cannot be typed safely: %q", out)
			}
			if !strings.Contains(out, "cannot be typed safely") || !strings.Contains(out, "sudo ctrlz admin sms discard sms_ir") {
				t.Errorf("the explanation or the discard line is missing: %q", out)
			}
		})
	}
}

// TestEveryCommandStringNamesTheHostForm reads the string literals of the four files whose text reaches an operator. A string that
// names a command of reset-password, reset-totp, unlock or sms names `sudo ctrlz admin`, never `ctrlz-admin`, because after this lane
// the host has no ctrlz-admin on its PATH (10.10.3). A string that names a keys verb keeps the one-off form until T-566.
func TestEveryCommandStringNamesTheHostForm(t *testing.T) {
	fset := token.NewFileSet()
	seen := 0
	for _, name := range []string{"sms.go", "accounts.go", "keys.go", "output.go"} {
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		ast.Inspect(f, func(n ast.Node) bool {
			lit, ok := n.(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				return true
			}
			s, err := strconv.Unquote(lit.Value)
			if err != nil {
				return true
			}
			for _, bad := range []string{"ctrlz-admin sms", "ctrlz-admin reset-", "ctrlz-admin unlock"} {
				if strings.Contains(s, bad) {
					t.Errorf("%s: %q names %q, the in-container form: use sudo ctrlz admin", name, s, bad)
				}
			}
			for i := 0; ; {
				j := strings.Index(s[i:], "ctrlz admin ")
				if j < 0 {
					break
				}
				seen++
				if i+j < 5 || s[i+j-5:i+j] != "sudo " {
					t.Errorf("%s: %q names ctrlz admin without sudo", name, s)
				}
				i += j + 1
			}
			return true
		})
	}
	if seen < 8 {
		t.Fatalf("only %d host-form commands were found: the walk reads the wrong strings", seen)
	}
}

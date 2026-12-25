package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/realrun"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// unannouncedRegistry is the shipped registry with nothing announced, so that a test of "nothing is announced" stays one, and
// reaches no network, after the first source is announced.
func unannouncedRegistry(t *testing.T) *source.Registry {
	t.Helper()
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	return reg.Unannounced()
}

func writeFile(t *testing.T, path, text string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// Catches: the job's one command choosing the run mode while nothing is announced, or the licence mode once a source is; a source
// outside the owner's table being fetched (one/a of the fixture is announced and not approved).
func TestCatalogR1ChoosesItsModeAndAsksOnlyForApprovedSources(t *testing.T) {
	d := fixtureDeps(t)
	code, out, errText := doWith(t, d, "catalog", "r1")
	if code != 0 || !strings.Contains(out, "r1 source id=bootmortis result=ok") || !strings.Contains(out, "r1 summary mode=run sources=1 problems=0 not_pinned=0") {
		t.Fatalf("code %d\n%s\n%s", code, out, errText)
	}
	if strings.Contains(out, "one/a") || strings.Contains(out, "svc.example") {
		t.Errorf("a source outside the table, or a name of a list:\n%s", out)
	}
	code, out, _ = doWith(t, d, "catalog", "r1", "--mode", "licences")
	if code != 0 || !strings.Contains(out, "r1-pin id=bootmortis licence_sha256="+hexSum(licText)) {
		t.Errorf("licences: %d\n%s", code, out)
	}
	for _, args := range [][]string{{"catalog", "r1", "--mode", "all"}, {"catalog", "r1", "--eval", "x"}, {"catalog", "r1", "x"}, {"catalog", "r1-pin"}} {
		if code, _, _ := doWith(t, d, args...); code != 1 {
			t.Errorf("%v: code %d, want 1", args, code)
		}
	}
}

// Catches: a pins file that the run does not apply, so that the second run of the job reads the licence texts again and judges no
// list; or a pins file that is read loosely, so that a damaged one is taken as "nothing pinned".
func TestCatalogR1TakesItsPinsFromTheFile(t *testing.T) {
	d := fixtureDeps(t)
	fixture, err := d.registry()
	if err != nil {
		t.Fatal(err)
	}
	// As the shipped file is: nothing announced, so only the pins file can make this a run of the lists.
	d.registry = func() (*source.Registry, error) { return fixture.Unannounced(), nil }
	pins := filepath.Join(t.TempDir(), "pins.yaml")
	writeFile(t, pins, "# none yet\npins: {}\n")
	code, out, errText := doWith(t, d, "catalog", "r1", "--pins", pins)
	if code != 0 || !strings.Contains(out, "r1 summary mode=licences") || strings.Contains(out, "r1 source ") {
		t.Fatalf("no pin: code %d\n%s\n%s", code, out, errText)
	}
	writeFile(t, pins, string(realrun.PinFile(map[string]string{"bootmortis": hexSum(licText)})))
	code, out, errText = doWith(t, d, "catalog", "r1", "--pins", pins)
	if code != 0 || !strings.Contains(out, "r1 source id=bootmortis result=ok licence=pinned") {
		t.Fatalf("one pin: code %d\n%s\n%s", code, out, errText)
	}
	writeFile(t, pins, "pinz: {}\n")
	if code, out, _ := doWith(t, d, "catalog", "r1", "--pins", pins); code != 1 || out != "" {
		t.Errorf("a damaged pins file: code %d\n%s", code, out)
	}
}

// Fixed rule 4: the yes is for GitHub Actions. Catches: the built tool fetching when a person runs it anywhere else, and a check
// that only the script makes.
func TestCatalogR1RefusesOutsideGitHubActions(t *testing.T) {
	for name, in := range map[string]func() bool{"not in Actions": func() bool { return false }, "unknown": nil} {
		d := fixtureDeps(t)
		d.inActions = in
		d.getter = func(*source.Registry) (fetch.Getter, error) {
			t.Fatalf("%s: a fetch client was built", name)
			return nil, nil
		}
		code, out, errText := doWith(t, d, "catalog", "r1")
		if code != 1 || out != "" || !strings.Contains(errText, "GitHub Actions only") {
			t.Errorf("%s: code %d %q %q", name, code, out, errText)
		}
	}
	t.Setenv("GITHUB_ACTIONS", "")
	if realDeps().inActions() {
		t.Error("an empty GITHUB_ACTIONS is taken as Actions")
	}
	t.Setenv("GITHUB_ACTIONS", "true")
	if !realDeps().inActions() {
		t.Error("GITHUB_ACTIONS=true is not taken as Actions")
	}
}

// The pins file the job reads. Catches: a committed file that does not load, or that names a source the registry or the owner's
// table does not have, which would otherwise show only in the manual run.
func TestTheCommittedPinsFileAppliesToTheShippedRegistry(t *testing.T) {
	pins, err := readPins(filepath.Join("..", "..", "scripts", "catalog-r1-pins.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	reg, err := source.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := realrun.Apply(reg, realrun.Approved(), pins); err != nil {
		t.Fatal(err)
	}
}

// Catches: r1-pin pinning a text that is not the declared licence without a person naming it, pinning a hash no run printed,
// dropping or replacing an earlier pin, writing over a file, or writing anything that announces a source to a panel.
func TestCatalogR1PinWritesThePinsFile(t *testing.T) {
	d := fixtureDeps(t)
	d.registry = func() (*source.Registry, error) { return unannouncedRegistry(t), nil }
	dir := t.TempDir()
	logFile, first := filepath.Join(dir, "log"), filepath.Join(dir, "first.yaml")
	good, odd := hexSum(licText), hexSum([]byte("a page"))
	writeFile(t, logFile, "2026-12-23T10:00:00.1Z r1-pin id=dbip licence_sha256="+good+"\n"+
		"2026-12-23T10:00:00.1Z r1-unpinnable id=oisd/big licence_sha256="+odd+"\n")
	read := func(path string) map[string]string {
		t.Helper()
		pins, err := readPins(path)
		if err != nil {
			t.Fatal(err)
		}
		return pins
	}
	args := []string{"catalog", "r1-pin", "--log", logFile, "--out", first}
	if code, o, e := doWith(t, d, args...); code != 0 || !strings.Contains(o, "pinned 1 sources") || !strings.Contains(o, "not pinned: oisd/big") {
		t.Fatalf("code %d %q %q", code, o, e)
	}
	if got := read(first); len(got) != 1 || got["dbip"] != good {
		t.Fatalf("pins %v", got)
	}
	if code, _, _ := doWith(t, d, args...); code != 1 {
		t.Error("an existing file was written over")
	}
	for _, bad := range []string{"oisd/big=" + good, "oisd/small=" + odd, "dbip=" + odd, "oisd/big", "=" + odd} {
		out := filepath.Join(dir, "bad.yaml")
		if code, _, _ := doWith(t, d, "catalog", "r1-pin", "--log", logFile, "--accept", bad, "--out", out); code != 1 {
			t.Errorf("--accept %s was taken", bad)
		}
		if _, err := os.Stat(out); err == nil {
			t.Fatalf("--accept %s left a file", bad)
		}
	}
	second := filepath.Join(dir, "second.yaml")
	writeFile(t, logFile, "r1-unpinnable id=oisd/big licence_sha256="+odd+"\n")
	if code, _, _ := doWith(t, d, "catalog", "r1-pin", "--log", logFile, "--pins", first, "--out", second); code != 1 {
		t.Error("a log that pins nothing wrote a file")
	}
	if code, o, e := doWith(t, d, "catalog", "r1-pin", "--log", logFile, "--pins", first, "--accept", "oisd/big="+odd, "--out", second); code != 0 {
		t.Fatalf("code %d %q %q", code, o, e)
	}
	if got := read(second); len(got) != 2 || got["dbip"] != good || got["oisd/big"] != odd {
		t.Fatalf("pins %v", got)
	}
	writeFile(t, logFile, "r1-pin id=dbip licence_sha256="+odd+"\n")
	if code, _, _ := doWith(t, d, "catalog", "r1-pin", "--log", logFile, "--pins", second, "--out", filepath.Join(dir, "third.yaml")); code != 1 {
		t.Error("another hash replaced a pinned one")
	}
}

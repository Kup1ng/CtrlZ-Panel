package main

import (
	"bytes"
	"io/fs"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The keygen and init commands of the root page, as an owner copies them, run on this program in an empty folder that holds
// only what the page says to carry there. Mutations caught: a command of the page with a flag or a file name the program does
// not take; an init that names a public key no earlier step of the page makes.
func TestTheRootPageCommandsMakeARoot(t *testing.T) {
	// Resolved before the first change of folder.
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	for _, lang := range []string{"en", "fa"} {
		b, err := os.ReadFile(filepath.Join(content, lang, "tech", "root-ceremony.mdx"))
		if err != nil {
			t.Fatal(err)
		}
		_, section, ok := strings.Cut(string(b), `\{#init\}`)
		if !ok {
			t.Fatalf("%s: the root page has no init section", lang)
		}
		section, _, _ = strings.Cut(section, `\{#sign-release\}`)
		dir := t.TempDir()
		t.Chdir(dir)
		// The panel's two public halves, under the names `ctrlz-host keys` gives them.
		for _, n := range []string{"policy_key_pub", "catalog_key_pub"} {
			if code, msg := asProgram(t, "keygen", "--out", n+".key", "--i-understand-online"); code != 0 {
				t.Fatalf("keygen: exit %d, %q", code, msg)
			}
			if err := os.Rename(n+".key.pub", n); err != nil {
				t.Fatal(err)
			}
		}
		var ran []string
		for _, line := range strings.Split(section, "\n") {
			args, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "./ctrlz-root ")
			if !ok {
				continue
			}
			words := strings.Fields(args)
			ran = append(ran, words[0])
			// The machine of this test may have a Docker socket, which the offline machine of the page has not.
			if code, msg := asProgram(t, append(words, "--i-understand-online")...); code != 0 {
				t.Fatalf("%s: %q: exit %d, %q", lang, line, code, msg)
			}
		}
		if strings.Join(ran, " ") != "keygen init" {
			t.Fatalf("%s: the page runs %v, want keygen and init", lang, ran)
		}
		if root, err := trust.ReadRootFile(filepath.Join("root", trust.RootFile)); err != nil || root.Version != 1 {
			t.Errorf("%s: root/%s: version %v, %v", lang, trust.RootFile, root.GetVersion(), err)
		}
	}
}

// pageSection is the text of a page from the heading with one anchor to the heading with another.
func pageSection(t *testing.T, content, lang, page, from, to string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(content, lang, "tech", page+".mdx"))
	if err != nil {
		t.Fatal(err)
	}
	_, s, ok := strings.Cut(strings.ReplaceAll(string(b), "\r\n", "\n"), `\{#`+from+`\}`)
	if !ok {
		t.Fatalf("%s: %s has no section %s", lang, page, from)
	}
	s, _, ok = strings.Cut(s, `\{#`+to+`\}`)
	if !ok {
		t.Fatalf("%s: %s has no section %s after %s", lang, page, to, from)
	}
	return s
}

// fences are the bodies of the fenced blocks of a section, each of which the page draws with one copy button.
func fences(section string) []string {
	var out []string
	parts := strings.Split(section, "\n```")
	for i := 1; i < len(parts); i += 2 {
		out = append(out, strings.TrimPrefix(parts[i], "\n"))
	}
	return out
}

// theMedia are the four media of the root page, in the order of the drive letters of its Windows blocks.
var theMedia = []string{"A", "A2", "B", "B2"}

var theMachineKeys = []string{"root/root-1.key", "root/root-2.key", "root/root-3.key", "catalog_offline.key"}

// ceremony changes into an empty folder, makes the root there with the commands of the root page, and makes the four media
// as folders under media/. It returns the folder.
func ceremony(t *testing.T, content, lang string) string {
	t.Helper()
	dir := t.TempDir()
	t.Chdir(dir)
	for _, m := range theMedia {
		if err := os.MkdirAll(filepath.Join(dir, "media", m), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for _, n := range []string{"policy_key_pub", "catalog_key_pub"} {
		if code, msg := asProgram(t, "keygen", "--out", n+".key", "--i-understand-online"); code != 0 {
			t.Fatalf("keygen: exit %d, %q", code, msg)
		}
		if err := os.Rename(n+".key.pub", n); err != nil {
			t.Fatal(err)
		}
	}
	for _, line := range strings.Split(pageSection(t, content, lang, "root-ceremony", "init", "media"), "\n") {
		if args, ok := strings.CutPrefix(line, "./ctrlz-root "); ok {
			if code, msg := asProgram(t, append(strings.Fields(args), "--i-understand-online")...); code != 0 {
				t.Fatalf("%s: %q: exit %d, %q", lang, line, code, msg)
			}
		}
	}
	return dir
}

// stillHere counts the private keys that are still on the machine.
func stillHere(t *testing.T) int {
	t.Helper()
	n := 0
	for _, key := range theMachineKeys {
		if _, err := os.Stat(key); err == nil {
			n++
		} else if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	return n
}

// damage is what goes wrong on the way from the copy to the delete.
type damage struct {
	name      string
	missing   string // this medium is not there
	unmounted string // this medium is a folder of the machine itself: nothing is mounted on it
	spoilt    string // this copy differs from the key on the machine
	held      string // under media/: a key that lies there before the copy, as on an old medium left in
	gone      string // under media/: the file that was to be written over is not there
	old, at   string // the old medium `old` stands where the medium `at` should: another mount point or drive letter
	rotate    string // rotate refused: it wrote no root-2.json ("none"), or the one here is of an earlier try ("stale")
	linuxOnly bool
}

// copyStops says that the copy block has to write nothing at all.
func (d damage) copyStops() bool { return d.missing+d.unmounted+d.old+d.rotate+d.held+d.gone != "" }

func (d damage) keysStay() bool { return d.copyStops() || d.spoilt != "" }

func damages() []damage {
	out := []damage{{name: "all four media are there"}}
	for _, m := range theMedia {
		out = append(out, damage{name: "medium " + m + " is missing", missing: m})
	}
	return append(out,
		damage{name: "nothing is mounted on B", unmounted: "B", linuxOnly: true},
		damage{name: "a copy on A2 differs", spoilt: "A2/root-2.key"},
		damage{name: "a copy on B2 differs", spoilt: "B2/root-3.key"},
		// A whole new root with an old medium still in: each of the four alone, so that none is forgotten.
		damage{name: "A holds an old key", held: "A/root-1.key"},
		damage{name: "A2 holds an old key", held: "A2/root-2.key"},
		damage{name: "B holds an old key", held: "B/root-3.key"},
		damage{name: "B2 holds an old key", held: "B2/root-3.key"},
	)
}

func (d damage) before(t *testing.T, dir string) {
	t.Helper()
	if d.old != "" {
		at := filepath.Join(dir, "media", d.at)
		if err := os.RemoveAll(at); err != nil {
			t.Fatal(err)
		}
		if err := os.CopyFS(at, os.DirFS(filepath.Join(dir, "media", d.old))); err != nil {
			t.Fatal(err)
		}
	}
	switch d.rotate {
	case "none":
		if err := os.Remove(filepath.Join(dir, "root-2.json")); err != nil {
			t.Fatal(err)
		}
	case "stale":
		long := time.Now().Add(-time.Hour)
		if err := os.Chtimes(filepath.Join(dir, "root-2.json"), long, long); err != nil {
			t.Fatal(err)
		}
	}
	if d.held != "" {
		if err := os.WriteFile(filepath.Join(dir, "media", filepath.FromSlash(d.held)), []byte("an old key\n"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if d.gone != "" {
		if err := os.Remove(filepath.Join(dir, "media", filepath.FromSlash(d.gone))); err != nil {
			t.Fatal(err)
		}
	}
	if d.missing != "" {
		if err := os.RemoveAll(filepath.Join(dir, "media", d.missing)); err != nil {
			t.Fatal(err)
		}
	}
	if d.unmounted != "" {
		if err := os.WriteFile(filepath.Join(dir, "media", d.unmounted+".unmounted"), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func (d damage) afterCopy(t *testing.T, dir string) {
	t.Helper()
	if d.spoilt == "" {
		return
	}
	p := filepath.Join(dir, "media", filepath.FromSlash(d.spoilt))
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("the copy block made no %s", d.spoilt)
	}
	if err := os.WriteFile(p, []byte("not the key\n"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// heldByTheMedia fails unless each medium holds what the page says it does.
func heldByTheMedia(t *testing.T, dir string) {
	t.Helper()
	a := []string{"root-1.key", "root-2.key", "catalog_offline.key", "catalog_offline.key.pub", "root.json"}
	b := []string{"root-3.key", "root.json"}
	for m, files := range map[string][]string{"A": a, "A2": a, "B": b, "B2": b} {
		for _, f := range files {
			if st, err := os.Stat(filepath.Join(dir, "media", m, f)); err != nil || st.Size() == 0 {
				t.Errorf("medium %s holds no %s: %v", m, f, err)
			}
		}
	}
}

// findmntStub is the findmnt of these tests: a folder is a mounted medium unless a file beside it says it is not.
const findmntStub = `findmnt() { [ -d "$1" ] && [ ! -e "$1.unmounted" ]; }` + "\n"

// asZsh makes a glob that matches nothing stop its command, as zsh does, the login shell of many an owner. bash by itself
// hands the pattern on, and a check that lists with a glob then looks right although in zsh it passes.
const asZsh = "shopt -s failglob\n"

// The copy and delete blocks of the root page, each pasted whole into a shell that goes on after a failed line, as an
// owner's does. The keys leave the machine only when four mounted media hold them; with one medium missing, unmounted or
// holding another file, every private key stays. Then each signing command signs with the copies.
// Mutations caught: the delete in one block with the copy, or not chained to the checks; a medium or a file the checks
// forget; the mount check gone from either block; a signing command without --kind, or with a flag or path the program does
// not take.
func TestTheRootPageSignsWithTheKeysOnTheMedia(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the copy commands of the page: %v", err)
	}
	for _, lang := range []string{"en", "fa"} {
		var copyBlock, deleteBlock string
		for _, b := range fences(pageSection(t, content, lang, "root-ceremony", "media", "sign-release")) {
			switch {
			case strings.HasPrefix(b, "findmnt ") && strings.Contains(b, "rm "):
				deleteBlock = b
			case strings.HasPrefix(b, "findmnt ") && strings.Contains(b, "cp "):
				copyBlock = b
			}
		}
		if copyBlock == "" || deleteBlock == "" {
			t.Fatalf("%s: no copy block or no delete block", lang)
		}
		if strings.Contains(copyBlock, "rm ") {
			t.Fatalf("%s: the copy block deletes: one paste must not copy and delete", lang)
		}
		signSection := pageSection(t, content, lang, "root-ceremony", "sign-release", "files")
		for _, d := range damages() {
			dir := ceremony(t, content, lang)
			here := strings.NewReplacer("/media/", filepath.ToSlash(dir)+"/media/").Replace
			paste := func(block string) string {
				// A failed line is what some of the cases are about, so the status is not the judge: the files are.
				out, _ := exec.Command(sh, "-c", asZsh+findmntStub+here(block)).CombinedOutput()
				return string(out)
			}
			d.before(t, dir)
			before := mediaTree(t)
			first := paste(copyBlock)
			// With a medium not there, or nothing mounted on it, or a key on one already, nothing is written at all: a key
			// copied into a folder of this machine stays on its disk, under whatever is mounted there later, and one copied
			// onto an old medium ends the old key.
			if d.copyStops() && !maps.Equal(mediaTree(t), before) {
				t.Errorf("%s: %s: the copy block wrote on a medium; it said %q", lang, d.name, first)
			}
			d.afterCopy(t, dir)
			out := paste(deleteBlock)
			want := 0
			if d.keysStay() {
				want = len(theMachineKeys)
			}
			if got := stillHere(t); got != want || strings.Contains(out, "deleted") == d.keysStay() {
				t.Errorf("%s: %s: %d private keys are on the machine, want %d; the block said %q", lang, d.name, got, want, out)
				continue
			}
			if d.keysStay() {
				continue
			}
			heldByTheMedia(t, dir)
			signed := 0
			for _, line := range strings.Split(signSection, "\n") {
				args, ok := strings.CutPrefix(line, "./ctrlz-root sign-manifest ")
				if !ok {
					continue
				}
				words := strings.Fields(here(args))
				i := slices.Index(words, "--kind")
				if i < 0 {
					t.Fatalf("%s: a signing command with no --kind: %s", lang, line)
				}
				writeUnsigned(t, words[len(words)-1], words[i+1])
				if code, msg := asProgram(t, append([]string{"sign-manifest", "--i-understand-online"}, words...)...); code != 0 {
					t.Errorf("%s: %q: exit %d, %q", lang, line, code, msg)
				}
				signed++
			}
			if signed != 2 {
				t.Errorf("%s: the sign-release section signs %d manifests, want 2", lang, signed)
			}
		}
	}
}

// powerShell is the PowerShell of this machine.
func powerShell(t *testing.T) string {
	t.Helper()
	ps, err := exec.LookPath("pwsh")
	if err != nil {
		ps, err = exec.LookPath("powershell")
	}
	if err != nil {
		// The runners have pwsh; a run there without it must not pass for one that checked the blocks.
		if os.Getenv("CI") != "" {
			t.Fatal("no PowerShell on this runner")
		}
		t.Skip("no PowerShell")
	}
	return ps
}

// pastePowerShell runs a block as a pasted one: read from standard input, and the empty line ends it.
func pastePowerShell(ps, block string) string {
	cmd := exec.Command(ps, "-NoProfile", "-NonInteractive", "-Command", "-")
	cmd.Stdin = strings.NewReader(block + "\n\n")
	// Every ctrlz-root that the block starts is this test binary.
	cmd.Env = append(os.Environ(), "CTRLZ_AS_ROOT=1")
	out, _ := cmd.CombinedOutput()
	return string(out)
}

// The Windows blocks of the same step, with folders for the drive letters. A pasted line of PowerShell goes on after a
// failed one too, so each block is one statement that an error ends. Mutations caught: a compare that passes on a missing
// or another file; a delete outside the block that compares; a block that PowerShell cannot run.
func TestTheRootPageWindowsBlocksKeepTheKeys(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	ps := powerShell(t)
	for _, lang := range []string{"en", "fa"} {
		var blocks []string
		for _, b := range fences(pageSection(t, content, lang, "root-ceremony", "media", "sign-release")) {
			if strings.HasPrefix(b, "& {") {
				blocks = append(blocks, b)
			}
		}
		if len(blocks) != 2 || strings.Contains(blocks[0], "Remove-Item") || !strings.Contains(blocks[1], "Remove-Item") {
			t.Fatalf("%s: want a Windows block that copies and one that compares and deletes, got %d blocks", lang, len(blocks))
		}
		// Every start of PowerShell is slow, so one language runs every case and the other the two that matter most.
		cases := damages()
		if lang == "fa" {
			cases = []damage{{name: "all four media are there"}, {name: "medium B is missing", missing: "B"}}
		}
		for _, d := range cases {
			if d.linuxOnly {
				continue
			}
			dir := ceremony(t, content, lang)
			paste := func(block string) string {
				for i, letter := range []string{"E:", "F:", "G:", "H:"} {
					block = strings.ReplaceAll(block, "'"+letter+"'", "'"+filepath.Join(dir, "media", theMedia[i])+"'")
				}
				return pastePowerShell(ps, block)
			}
			d.before(t, dir)
			before := mediaTree(t)
			first := paste(blocks[0])
			if d.copyStops() && !maps.Equal(mediaTree(t), before) {
				t.Errorf("%s: %s: the copy block wrote on a medium; it said %q", lang, d.name, first)
			}
			d.afterCopy(t, dir)
			out := paste(blocks[1])
			want := 0
			if d.keysStay() {
				want = len(theMachineKeys)
			}
			if got := stillHere(t); got != want {
				t.Errorf("%s: %s: %d private keys are on the machine, want %d; the blocks said %q and %q", lang, d.name, got, want, first, out)
			} else if !d.keysStay() {
				heldByTheMedia(t, dir)
			}
		}
	}
}

// lossBlocks are the command blocks of one case of the section about a lost or stolen root key: the change of the root, then
// the copy of the new keys and the delete, for Linux and for Windows.
type lossBlocks struct{ rotate, copy, delete, winRotate, winCopy, winDelete string }

// lossPageBlocks reads the blocks of that section: those of root key 3, of root key 1 and of medium A.
func lossPageBlocks(t *testing.T, lang, section string) (key3, key1, mediumA lossBlocks) {
	t.Helper()
	for _, b := range fences(section) {
		of := &key1
		switch {
		case strings.Contains(b, "root-3-new"):
			of = &key3
		case strings.Contains(b, "root-2-new"):
			of = &mediumA
		}
		// The blocks of root key 1 or 2 begin with the number of the key.
		body := strings.TrimPrefix(b, "k=1\n")
		var slot *string
		switch {
		case strings.HasPrefix(b, "./ctrlz-root "):
			slot = &of.rotate
		case strings.HasPrefix(body, "findmnt ") && strings.Contains(b, "rm "):
			slot = &of.delete
		case strings.HasPrefix(body, "findmnt "):
			slot = &of.copy
		case strings.HasPrefix(b, "& {") && strings.Contains(b, `.\ctrlz-root.exe`):
			slot = &of.winRotate
		case strings.HasPrefix(b, "& {") && strings.Contains(b, "Remove-Item"):
			slot = &of.winDelete
		case strings.HasPrefix(b, "& {"):
			slot = &of.winCopy
		default:
			t.Fatalf("%s: a block of the section that is none of the known ones: %q", lang, b)
		}
		if *slot != "" {
			t.Fatalf("%s: two blocks of one sort: %q", lang, b)
		}
		*slot = b
	}
	for _, c := range []lossBlocks{key3, key1, mediumA} {
		if c.rotate == "" || c.copy == "" || c.delete == "" || c.winRotate == "" || c.winCopy == "" || c.winDelete == "" {
			t.Fatalf("%s: a case lacks a block: %+v", lang, c)
		}
		if strings.Contains(c.copy, "rm ") || strings.Contains(c.winCopy, "Remove-Item") {
			t.Fatalf("%s: a copy block deletes: one paste must not copy and delete", lang)
		}
	}
	return key3, key1, mediumA
}

// loss is one way to lose a root key, as the compromise page takes it.
type loss struct {
	name     string
	blocks   lossBlocks
	replaced []int             // the numbers of the root keys that are replaced
	lost     []string          // under media/: what is gone, or on A and A2 can no longer be read
	newMedia []string          // where the new keys go, in the order of the drive letters of the Windows blocks
	onA      bool              // they go on media A and A2, which keep their other key, and not on empty media
	newKeys  map[string]string // a new private key on the machine to its name on the media
	codeEnds bool              // a release signed before, with root keys 1 and 2, no longer verifies
}

// losses are the cases of one language. The last is the one the page words as a change of numbers: root key 2 with the
// blocks of root key 1, of which the copy and delete blocks take the number in one variable.
func losses(t *testing.T, content, lang string) []loss {
	t.Helper()
	section := pageSection(t, content, lang, "compromise", "root-key", "domain-key")
	// The page has to say what a new root key 1 or 2 ends, what the upgrade then says, and the way back to a panel server.
	for _, want := range []string{"`node`", "`xray`", "`panel`", "`not_kept`", "`ctrlz rollback`", "`panel install`", " 26", "`restore rehearse`",
		"`root-N.root.json`", "`restore full`", "`sudo ctrlz root install root-2.json`", "`J:`"} {
		if !strings.Contains(section, want) {
			t.Errorf("%s: the section about a lost root key does not say %s", lang, want)
		}
	}
	key3, key1, mediumA := lossPageBlocks(t, lang, section)
	// One change in each block and nothing else: a name left to change by hand writes over the other root key.
	second := func(block, one, two string) string {
		out := strings.Replace(block, one, two, 1)
		if strings.Count(block, one) != 1 || strings.Contains(out, "root-1") {
			t.Fatalf("%s: %q does not turn this block to root key 2: %q", lang, two, block)
		}
		return out
	}
	rotate := strings.NewReplacer("/media/A/root-2.key", "/media/A/root-1.key", `E:\root-2.key`, `E:\root-1.key`, "root-1-new", "root-2-new",
		"OLD_ID_1", "OLD_ID_2")
	key2 := lossBlocks{
		rotate: rotate.Replace(key1.rotate), winRotate: rotate.Replace(key1.winRotate),
		copy: second(key1.copy, "k=1\n", "k=2\n"), delete: second(key1.delete, "k=1\n", "k=2\n"),
		winCopy: second(key1.winCopy, "$k = 1\n", "$k = 2\n"), winDelete: second(key1.winDelete, "$k = 1\n", "$k = 2\n"),
	}
	return []loss{
		{name: "root key 3", blocks: key3, replaced: []int{3}, lost: []string{"B"}, newMedia: []string{"newB", "newB2"},
			newKeys: map[string]string{"root-3-new.key": "root-3.key"}},
		{name: "medium A", blocks: mediumA, replaced: []int{1, 2}, lost: []string{"A"}, newMedia: []string{"newA", "newA2"},
			newKeys: map[string]string{"root-1-new.key": "root-1.key", "root-2-new.key": "root-2.key", "catalog_offline_new.key": "catalog_offline.key"}, codeEnds: true},
		{name: "root key 1", blocks: key1, replaced: []int{1}, lost: []string{"A/root-1.key", "A2/root-1.key"}, newMedia: []string{"A", "A2"}, onA: true,
			newKeys: map[string]string{"root-1-new.key": "root-1.key"}, codeEnds: true},
		{name: "root key 2", blocks: key2, replaced: []int{2}, lost: []string{"A/root-2.key", "A2/root-2.key"}, newMedia: []string{"A", "A2"}, onA: true,
			newKeys: map[string]string{"root-2-new.key": "root-2.key"}, codeEnds: true},
	}
}

// mediaAfterStep6 leaves the machine and the media as step 6 of the root page does: each key on its two media and none on the
// machine. The blocks of that step have their own test.
func mediaAfterStep6(t *testing.T) {
	t.Helper()
	a := []string{"root/root-1.key", "root/root-2.key", "catalog_offline.key", "catalog_offline.key.pub", "root/root.json"}
	b := []string{"root/root-3.key", "root/root.json"}
	for m, files := range map[string][]string{"A": a, "A2": a, "B": b, "B2": b} {
		for _, f := range files {
			if err := os.WriteFile(filepath.Join("media", m, filepath.Base(f)), contentOf(t, f), 0o600); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, key := range theMachineKeys {
		if err := os.Remove(key); err != nil {
			t.Fatal(err)
		}
	}
}

func contentOf(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// mediaTree is every file of every medium, by its path under media/.
func mediaTree(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(os.DirFS("media"), ".", func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out[p] = string(contentOf(t, filepath.Join("media", filepath.FromSlash(p))))
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// oldIsUntouched holds the media to what the blocks of a case may do with them: they write the new keys and the public root
// files on the two media of the case, and change nothing else, on those two or on any other.
func oldIsUntouched(t *testing.T, what string, c loss, before map[string]string) {
	t.Helper()
	after := mediaTree(t)
	mayWrite := func(p string) bool {
		m, f, _ := strings.Cut(p, "/")
		if !slices.Contains(c.newMedia, m) {
			return false
		}
		if strings.HasPrefix(f, "root") && strings.HasSuffix(f, ".json") {
			return true
		}
		for _, onMedia := range c.newKeys {
			if f == onMedia || (f == onMedia+".pub" && onMedia == "catalog_offline.key") {
				return true
			}
		}
		return false
	}
	for p, was := range before {
		if got, ok := after[p]; (!ok || got != was) && !mayWrite(p) {
			t.Errorf("%s: media/%s was changed or removed", what, p)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok && !mayWrite(p) {
			t.Errorf("%s: media/%s was written", what, p)
		}
	}
}

func publicID(t *testing.T, path string) string {
	t.Helper()
	b, err := trust.ReadKeyFile(path)
	if err != nil {
		t.Fatal(err)
	}
	k, err := trust.ParsePublic(b)
	if err != nil {
		t.Fatal(err)
	}
	return trust.KeyIDHex(k)
}

// signWithTheMedia signs a manifest of the kind with the keys named, against the chain given.
func signWithTheMedia(t *testing.T, kind, out string, args ...string) {
	t.Helper()
	writeUnsigned(t, out+".unsigned", kind)
	all := append([]string{"sign-manifest", "--i-understand-online", "--root", "root/root.json", "--kind", kind, "--out", out}, args...)
	if code, msg := asProgram(t, append(all, out+".unsigned")...); code != 0 {
		t.Fatalf("signing a %s manifest: exit %d, %q", kind, code, msg)
	}
}

func bashShell(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the commands of the page: %v", err)
	}
	return sh
}

// shellRotate pastes a Linux keygen and rotate block into a shell, with this program for ctrlz-root.
func shellRotate(t *testing.T, dir, block string) (int, string) {
	t.Helper()
	tool := "'" + filepath.ToSlash(os.Args[0]) + "'"
	block = strings.NewReplacer("./ctrlz-root keygen ", tool+" keygen --i-understand-online ",
		"./ctrlz-root rotate ", tool+" rotate --i-understand-online ", "/media/", filepath.ToSlash(dir)+"/media/").Replace(block)
	return outcome(t, exec.Command(bashShell(t), "-c", asZsh+block))
}

var driveFile = regexp.MustCompile(`\b([EFG]):\\([\w.-]+)`)

// powerShellRotate pastes the Windows block, with this program for ctrlz-root.exe and the folders of the test for the drive
// letters of step 6.
func powerShellRotate(ps, dir, block string) string {
	tool := "& '" + os.Args[0] + "'"
	block = strings.NewReplacer(`.\ctrlz-root.exe keygen `, tool+" keygen --i-understand-online ",
		`.\ctrlz-root.exe rotate `, tool+" rotate --i-understand-online ", `root\root.json`, "root/root.json").Replace(block)
	block = driveFile.ReplaceAllStringFunc(block, func(p string) string {
		m := driveFile.FindStringSubmatch(p)
		return "'" + filepath.Join(dir, "media", map[string]string{"E": "A", "F": "A2", "G": "B"}[m[1]], m[2]) + "'"
	})
	return pastePowerShell(ps, block)
}

// rotateByPage runs the keygen and rotate block of a case, with the words of the page replaced: the Windows one in ps, or
// with ps empty the Linux one. It returns what was said; the caller judges by the root file that had to be written.
func rotateByPage(t *testing.T, ps, dir string, blocks lossBlocks, with *strings.Replacer) string {
	t.Helper()
	if ps != "" {
		return powerShellRotate(ps, dir, with.Replace(blocks.winRotate))
	}
	code, msg := shellRotate(t, dir, with.Replace(blocks.rotate))
	if code != 0 {
		t.Fatalf("the rotate block: exit %d, %q", code, msg)
	}
	return msg
}

// replaceTheLostKey makes a root by the root page, signs a node manifest with it as the pages say, loses what the case loses
// and runs the commands of the case up to the new root. It judges that root and leaves the new media in place.
// ps is the PowerShell that runs the Windows block of the change, or empty for the Linux block.
func replaceTheLostKey(t *testing.T, content, lang string, c loss, ps string) (dir string) {
	t.Helper()
	dir = ceremony(t, content, lang)
	mediaAfterStep6(t)
	signWithTheMedia(t, "node", "before.json", "--key", "media/A/root-1.key", "--key", "media/A/root-2.key")
	old := []string{publicID(t, "root/root-1.key.pub"), publicID(t, "root/root-2.key.pub"), publicID(t, "root/root-3.key.pub")}
	offline := publicID(t, "catalog_offline.key.pub")
	for _, l := range c.lost {
		p := filepath.Join("media", filepath.FromSlash(l))
		// A key that can be read on no copy still has its file there, and the copy block wants the file it writes over.
		var err error
		if c.onA {
			err = os.WriteFile(p, []byte("unreadable\n"), 0o600)
		} else {
			err = os.RemoveAll(p)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	said := rotateByPage(t, ps, dir, c.blocks, strings.NewReplacer("OLD_ID_1", old[0], "OLD_ID_2", old[1], "OLD_ID_3", old[2]))
	base, err := trust.ReadRootFile(filepath.Join("root", trust.RootFile))
	if err != nil {
		t.Fatal(err)
	}
	env, err := trust.ReadEnvelopeFile("root-2.json")
	if err != nil {
		t.Fatalf("%s: %s: %v; the block said %q", lang, c.name, err, said)
	}
	next, err := trust.CurrentRoot(base, []*signv1.Envelope{env})
	if err != nil {
		t.Fatalf("%s: %s: %v", lang, c.name, err)
	}
	// The bundle grant of a root is its root keys.
	signers := trust.GrantIDs(next, signv1.Role_ROLE_BUNDLE)
	if len(signers) != 3 {
		t.Fatalf("%s: %s: %d root keys in the new root", lang, c.name, len(signers))
	}
	for _, n := range c.replaced {
		if slices.Contains(signers, old[n-1]) {
			t.Errorf("%s: %s: the replaced root key %d still signs", lang, c.name, n)
		}
	}
	// Medium A holds the offline catalog key too.
	if len(c.replaced) == 2 && slices.Contains(trust.GrantIDs(next, signv1.Role_ROLE_CATALOG), offline) {
		t.Errorf("%s: %s: the stolen offline catalog key is still named", lang, c.name)
	}
	// What the page says of a release signed before the change, asked of the function the panel and the nodes run.
	before, _, err := trust.ReadManifestFileSum("before.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manifest.VerifyManifest(before, next, signv1.Kind_KIND_NODE, time.Now().Unix()); (err != nil) != c.codeEnds {
		t.Errorf("%s: %s: a node manifest signed before the change: %v; the page says it verifies no more: %v", lang, c.name, err, c.codeEnds)
	}
	for _, m := range c.newMedia {
		if err := os.MkdirAll(filepath.Join("media", m), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// newKeyContents is what the new private keys and their public halves hold, read before any block may delete them.
func newKeyContents(t *testing.T, c loss) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for onMachine := range c.newKeys {
		out[onMachine] = contentOf(t, onMachine)
		out[onMachine+".pub"] = contentOf(t, onMachine+".pub")
	}
	return out
}

// judgeNewKeys holds the machine and the media to what the delete block must leave: with all well, no file of a new key on
// the machine and each key on both new media with root.json and every installed root-N.json; otherwise all still there.
func judgeNewKeys(t *testing.T, what string, c loss, keys map[string][]byte, chain []string, stay bool, said string) {
	t.Helper()
	for onMachine, b := range keys {
		_, err := os.Stat(onMachine)
		if stay {
			if err != nil {
				t.Errorf("%s: %s is gone from the machine although its copies are not all good; the block said %q", what, onMachine, said)
			}
			continue
		}
		// A public half left behind stops the next replacement under the same name.
		if !os.IsNotExist(err) {
			t.Errorf("%s: %s is still on the machine: %v; the block said %q", what, onMachine, err, said)
		}
		onMedia, private := c.newKeys[onMachine]
		if !private {
			continue
		}
		for _, m := range c.newMedia {
			if !bytes.Equal(contentOf(t, filepath.Join("media", m, onMedia)), b) {
				t.Errorf("%s: medium %s does not hold %s as %s", what, m, onMachine, onMedia)
			}
		}
	}
	if stay {
		return
	}
	for _, m := range c.newMedia {
		for _, f := range append([]string{"root/root.json"}, chain...) {
			if got, err := os.ReadFile(filepath.Join("media", m, filepath.Base(f))); err != nil || !bytes.Equal(got, contentOf(t, f)) {
				t.Errorf("%s: medium %s does not hold %s: %v", what, m, filepath.Base(f), err)
			}
		}
	}
	// A later command names catalog_offline.key.pub: after medium A it has to be the new key and not the stolen one.
	if pub, ok := keys["catalog_offline_new.key.pub"]; ok {
		if !bytes.Equal(contentOf(t, "catalog_offline.key.pub"), pub) {
			t.Errorf("%s: catalog_offline.key.pub on the machine still names the stolen key", what)
		}
	}
}

// newKeyDamages is what goes wrong with the media of the new keys, and before them.
func newKeyDamages(c loss) []damage {
	spoilt := c.newMedia[1] + "/"
	for _, onMedia := range c.newKeys {
		if strings.HasPrefix(onMedia, "root-") {
			spoilt = c.newMedia[1] + "/" + onMedia
			break
		}
	}
	out := []damage{
		{name: "both media are there"},
		{name: "the first medium is missing", missing: c.newMedia[0]},
		{name: "the second medium is missing", missing: c.newMedia[1]},
		{name: "nothing is mounted on the second", unmounted: c.newMedia[1], linuxOnly: true},
		{name: "a copy differs", spoilt: spoilt},
		{name: "rotate wrote nothing", rotate: "none"},
		{name: "root-2.json is of an earlier try", rotate: "stale"},
	}
	if c.onA {
		var file string
		for _, onMedia := range c.newKeys {
			file = onMedia
		}
		return append(out, damage{name: "a medium B stands as A", old: "B2", at: "A"}, damage{name: "a medium B stands as A2", old: "B2", at: "A2"},
			damage{name: "A has no file to write over", gone: "A/" + file}, damage{name: "A2 has no file to write over", gone: "A2/" + file})
	}
	return append(out, damage{name: "an old medium A stands as the first new one", old: "A2", at: c.newMedia[0]},
		damage{name: "an old medium B stands as the second new one", old: "B2", at: c.newMedia[1]})
}

// The section about a lost or stolen root key, run on a root made by the root page: the commands that replace the keys, then
// the copy and delete blocks with a medium missing, unmounted or holding another file, with an old medium where a new one
// should be and after a rotate that wrote nothing, then the signatures with the new media.
// Mutations caught: a command with too few signers for the old or the new set; a stolen key that stays; a new private key that
// no block copies, or one deleted without two checked copies; a copy written into a folder with nothing mounted on it, on a
// medium that holds a key already, or after a refused rotate; a public half left behind; a new key under a name the later
// commands do not read; the stolen public half left under the name they do read; the page no longer saying that releases
// signed before stop verifying.
func TestTheCompromisePageReplacesRootKeys(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the copy commands of the page: %v", err)
	}
	// One language runs every damage, so the two have to hold the same blocks.
	if en, fa := losses(t, content, "en"), losses(t, content, "fa"); !reflect.DeepEqual(en, fa) {
		t.Fatal("the two languages do not hold the same command blocks")
	}
	for _, lang := range []string{"en", "fa"} {
		for _, c := range losses(t, content, lang) {
			damages := newKeyDamages(c)
			if lang == "fa" {
				damages = damages[:1]
			}
			for _, d := range damages {
				what := lang + ": " + c.name + ": " + d.name
				dir := replaceTheLostKey(t, content, lang, c, "")
				paste := pasteShell(sh, dir)
				keys := newKeyContents(t, c)
				d.before(t, dir)
				before := mediaTree(t)
				first := paste(c.blocks.copy)
				if d.copyStops() && !maps.Equal(mediaTree(t), before) {
					t.Errorf("%s: the copy block wrote on a medium; it said %q", what, first)
				}
				d.afterCopy(t, dir)
				out := paste(c.blocks.delete)
				oldIsUntouched(t, what, c, before)
				if strings.Contains(out, "deleted") == d.keysStay() {
					t.Errorf("%s: the block said %q", what, out)
				}
				judgeNewKeys(t, what, c, keys, []string{"root-2.json"}, d.keysStay(), first+out)
				if d.keysStay() || !c.codeEnds || t.Failed() {
					continue
				}
				// The new release of the page, signed with the media that hold the new keys.
				m := "media/" + c.newMedia[0] + "/"
				signWithTheMedia(t, "node", "after.json", "--chain", "root-2.json", "--key", m+"root-1.key", "--key", m+"root-2.key")
				signWithTheMedia(t, "filters", "after-filters.json", "--chain", "root-2.json", "--key", m+"catalog_offline.key")
			}
		}
	}
}

// pasteShell pastes a Linux block of the page into a shell, with the folders of the test for the mount points.
func pasteShell(sh, dir string) func(string) string {
	return func(block string) string {
		block = strings.ReplaceAll(block, "/media/", filepath.ToSlash(dir)+"/media/")
		out, _ := exec.Command(sh, "-c", asZsh+findmntStub+block).CombinedOutput()
		return string(out)
	}
}

// pasteWindows pastes a Windows block with a folder for each drive letter: E: to H: are the media of step 6, in its order,
// and J: and K: the two new ones of the case.
func pasteWindows(ps, dir string, c loss) func(string) string {
	return func(block string) string {
		drives := map[string]string{"E:": "A", "F:": "A2", "G:": "B", "H:": "B2", "J:": c.newMedia[0], "K:": c.newMedia[1]}
		for letter, m := range drives {
			block = strings.ReplaceAll(block, "'"+letter+"'", "'"+filepath.Join(dir, "media", m)+"'")
		}
		return pastePowerShell(ps, block)
	}
}

// The Windows blocks of the same section, with the old media still plugged in under the letters of step 6.
// Mutations caught: as above, for PowerShell, in which a pasted line goes on after a failed one; a letter of step 6 for a new
// medium.
func TestTheCompromisePageWindowsBlocksKeepTheNewKeys(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	ps := powerShell(t)
	for _, lang := range []string{"en", "fa"} {
		for _, c := range losses(t, content, lang) {
			if !c.onA {
				for _, letter := range []string{"E:", "F:", "G:", "H:"} {
					if strings.Contains(c.blocks.winCopy+c.blocks.winDelete, letter) {
						t.Errorf("%s: %s: a block for new media names %s, which step 6 gives to an old one", lang, c.name, letter)
					}
				}
			}
			damages := newKeyDamages(c)
			// Every start of PowerShell is slow: the other language and root key 2 run one case each.
			if lang == "fa" && c.name != "medium A" {
				continue
			}
			if lang == "fa" {
				damages = damages[:1]
			}
			// Root key 2 is root key 1 with one number changed: the whole replacement, and the guard that reads the number.
			if c.name == "root key 2" {
				damages = slices.DeleteFunc(damages, func(d damage) bool { return d != damages[0] && d.gone == "" })
			}
			for _, d := range damages {
				if d.linuxOnly || d.missing == c.newMedia[0] {
					continue
				}
				what := lang + ": " + c.name + ": " + d.name
				dir := replaceTheLostKey(t, content, lang, c, ps)
				paste := pasteWindows(ps, dir, c)
				keys := newKeyContents(t, c)
				d.before(t, dir)
				before := mediaTree(t)
				first := paste(c.blocks.winCopy)
				if d.copyStops() && !maps.Equal(mediaTree(t), before) {
					t.Errorf("%s: the copy block wrote on a medium; it said %q", what, first)
				}
				d.afterCopy(t, dir)
				out := paste(c.blocks.winDelete)
				oldIsUntouched(t, what, c, before)
				judgeNewKeys(t, what, c, keys, []string{"root-2.json"}, d.keysStay(), first+out)
			}
		}
	}
}

// replaceRootKey3Again replaces root key 3 twice by the page, the second time with --chain and the next number, as the page
// says. The new media of the second change must hold the root file of the first too.
func replaceRootKey3Again(t *testing.T, content, ps string, pasteFor func(dir string, c loss) func(string) string, copyOf, deleteOf func(lossBlocks) string) {
	t.Helper()
	c := losses(t, content, "en")[0]
	dir := replaceTheLostKey(t, content, "en", c, ps)
	paste := pasteFor(dir, c)
	id := publicID(t, "root-3-new.key.pub")
	first := paste(copyOf(c.blocks))
	if out := paste(deleteOf(c.blocks)); !strings.Contains(out, "deleted") {
		t.Fatalf("the first replacement did not end: %q, %q", first, out)
	}
	// The media of the first replacement are medium B now, and two more empty ones are the new media.
	if err := os.RemoveAll(filepath.Join("media", "B2")); err != nil {
		t.Fatal(err)
	}
	empty := func() {
		for _, m := range c.newMedia {
			if err := os.RemoveAll(filepath.Join("media", m)); err != nil {
				t.Fatal(err)
			}
			if err := os.MkdirAll(filepath.Join("media", m), 0o700); err != nil {
				t.Fatal(err)
			}
		}
	}
	for i, m := range c.newMedia {
		if err := os.Rename(filepath.Join("media", m), filepath.Join("media", []string{"B", "B2"}[i])); err != nil {
			t.Fatal(err)
		}
	}
	empty()
	// keygen under the same name: the delete block has to have left neither half.
	rotated := rotateByPage(t, ps, dir, c.blocks, strings.NewReplacer("OLD_ID_3", id, "--out root-2.json", "--chain root-2.json --out root-3.json"))
	if _, err := os.Stat("root-3.json"); err != nil {
		t.Fatalf("the second change wrote no root-3.json: %v; the block said %q", err, rotated)
	}
	number := strings.NewReplacer("root-2.json", "root-3.json")
	cp, del := number.Replace(copyOf(c.blocks)), number.Replace(deleteOf(c.blocks))
	keys := newKeyContents(t, c)
	// The older root file differs on one medium: it is compared like the new one.
	said := paste(cp)
	spoil := damage{spoilt: c.newMedia[1] + "/root-2.json"}
	spoil.afterCopy(t, dir)
	out := paste(del)
	judgeNewKeys(t, "a chain file differs", c, keys, nil, true, said+out)
	empty()
	said = paste(cp)
	out = paste(del)
	if !strings.Contains(out, "deleted") {
		t.Fatalf("the second replacement did not end: %q, %q", said, out)
	}
	judgeNewKeys(t, "the second replacement", c, keys, []string{"root-2.json", "root-3.json"}, false, said+out)
	signWithTheMedia(t, "node", "again.json", "--chain", "root-2.json", "--chain", "root-3.json",
		"--key", "media/A/root-1.key", "--key", "media/"+c.newMedia[0]+"/root-3.key")
}

// Mutations caught: a delete block that leaves a public half, so that keygen refuses the name; a copy or compare that takes
// the new root file alone, so that the new media miss one of the chain.
func TestTheCompromisePageReplacesTheSameKeyAgain(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the copy commands of the page: %v", err)
	}
	replaceRootKey3Again(t, content, "", func(dir string, _ loss) func(string) string { return pasteShell(sh, dir) },
		func(b lossBlocks) string { return b.copy }, func(b lossBlocks) string { return b.delete })
}

func TestTheCompromisePageWindowsBlocksReplaceTheSameKeyAgain(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	ps := powerShell(t)
	replaceRootKey3Again(t, content, ps, func(dir string, c loss) func(string) string { return pasteWindows(ps, dir, c) },
		func(b lossBlocks) string { return b.winCopy }, func(b lossBlocks) string { return b.winDelete })
}

// keygenRefused runs the keygen and rotate block of every case, once for each key it makes, with a key already under that
// name, so that keygen refuses it. run returns what was said and whether the block said that it failed.
// Mutations caught: a rotate not tied to a keygen before it, which signs a root that names a key left by another try, on no
// medium of this one.
func keygenRefused(t *testing.T, content string, run func(dir string, blocks lossBlocks) (failed bool, said string)) {
	t.Helper()
	for _, c := range losses(t, content, "en") {
		for _, name := range slices.Sorted(maps.Keys(c.newKeys)) {
			dir := ceremony(t, content, "en")
			mediaAfterStep6(t)
			if code, msg := asProgram(t, "keygen", "--out", name, "--i-understand-online"); code != 0 {
				t.Fatalf("keygen: exit %d, %q", code, msg)
			}
			failed, said := run(dir, c.blocks)
			if _, err := os.Stat("root-2.json"); !failed || !os.IsNotExist(err) {
				t.Errorf("%s: %s was there: rotate ran or nothing said it failed (%v): %q", c.name, name, err, said)
			}
		}
	}
}

func TestTheCompromisePageRotatesOnlyAfterKeygen(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	keygenRefused(t, content, func(dir string, b lossBlocks) (bool, string) {
		code, msg := shellRotate(t, dir, b.rotate)
		return code != 0, msg
	})
}

func TestTheCompromisePageWindowsBlocksRotateOnlyAfterKeygen(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	ps := powerShell(t)
	keygenRefused(t, content, func(dir string, b lossBlocks) (bool, string) {
		said := powerShellRotate(ps, dir, b.winRotate)
		// The words of the block itself: what the program says alone does not stop a paste.
		return strings.Contains(said, "keygen failed"), said
	})
}

// writeUnsigned writes the unsigned manifest of a bundle of the kind the command names, valid now.
func writeUnsigned(t *testing.T, path, kind string) {
	t.Helper()
	k := signv1.Kind(signv1.Kind_value["KIND_"+strings.ToUpper(kind)])
	now := time.Now()
	payload, err := proto.Marshal(&signv1.Manifest{Kind: k, Version: 1, CreatedAt: now.Unix(), ExpiresAt: now.Add(time.Hour).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	b, err := trust.EncodeEnvelope(&signv1.Envelope{PayloadType: manifest.ManifestPayloadType(k), Payload: payload})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

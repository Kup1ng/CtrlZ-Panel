package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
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

// damage is what goes wrong with one medium on the way from the copy to the delete.
type damage struct {
	name      string
	missing   string // this medium is not there
	unmounted string // this medium is a folder of the machine itself: nothing is mounted on it
	spoilt    string // this copy differs from the key on the machine
	linuxOnly bool
}

func (d damage) keysStay() bool { return d.missing+d.unmounted+d.spoilt != "" }

func damages() []damage {
	out := []damage{{name: "all four media are there"}}
	for _, m := range theMedia {
		out = append(out, damage{name: "medium " + m + " is missing", missing: m})
	}
	return append(out,
		damage{name: "nothing is mounted on B", unmounted: "B", linuxOnly: true},
		damage{name: "a copy on A2 differs", spoilt: "A2/root-2.key"},
		damage{name: "a copy on B2 differs", spoilt: "B2/root-3.key"},
	)
}

func (d damage) before(t *testing.T, dir string) {
	t.Helper()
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
				out, _ := exec.Command(sh, "-c", findmntStub+here(block)).CombinedOutput()
				return string(out)
			}
			d.before(t, dir)
			paste(copyBlock)
			// With a medium not there, or nothing mounted on it, no key is written at all: one copied into a folder of this
			// machine stays on its disk, under whatever is mounted there later, and no later check sees it.
			if d.missing+d.unmounted != "" {
				if found, _ := filepath.Glob(filepath.Join("media", "*", "*.key")); len(found) != 0 {
					t.Errorf("%s: %s: the copy block wrote %v", lang, d.name, found)
				}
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
			first := paste(blocks[0])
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
type lossBlocks struct{ rotate, copy, delete, winCopy, winDelete string }

// lossPageBlocks reads the blocks of that section: those of root key 3 (medium B) and those of medium A.
func lossPageBlocks(t *testing.T, lang, section string) (key3, mediumA lossBlocks) {
	t.Helper()
	for _, b := range fences(section) {
		of := &mediumA
		if strings.Contains(b, "root-3-new") {
			of = &key3
		}
		var slot *string
		switch {
		case strings.HasPrefix(b, "./ctrlz-root "):
			slot = &of.rotate
		case strings.HasPrefix(b, "findmnt ") && strings.Contains(b, "rm "):
			slot = &of.delete
		case strings.HasPrefix(b, "findmnt "):
			slot = &of.copy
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
	for _, c := range []lossBlocks{key3, mediumA} {
		if c.rotate == "" || c.copy == "" || c.delete == "" || c.winCopy == "" || c.winDelete == "" {
			t.Fatalf("%s: a case lacks a block: %+v", lang, c)
		}
		if strings.Contains(c.copy, "rm ") || strings.Contains(c.winCopy, "Remove-Item") {
			t.Fatalf("%s: a copy block deletes: one paste must not copy and delete", lang)
		}
	}
	return key3, mediumA
}

// loss is one way to lose a root key, as the compromise page takes it.
type loss struct {
	name     string
	blocks   lossBlocks
	replaced []int             // the numbers of the root keys that are replaced
	lost     []string          // under media/: what is gone
	newMedia []string          // where the new keys go, in the order of E: and F: of the Windows blocks
	newKeys  map[string]string // a new private key on the machine to its name on the media
	codeEnds bool              // a release signed before, with root keys 1 and 2, no longer verifies
}

// losses are the cases of one language. The third is the one the page words as a change of names: root key 1, which no copy
// can read, with the blocks of root key 3.
func losses(t *testing.T, content, lang string) []loss {
	t.Helper()
	section := pageSection(t, content, lang, "compromise", "root-key", "domain-key")
	// The page has to say what a new root key 1 or 2 ends, and what the upgrade then says.
	for _, want := range []string{"`node`", "`xray`", "`panel`", "`not_kept`", "`ctrlz rollback`", "`root-1-new.key`"} {
		if !strings.Contains(section, want) {
			t.Errorf("%s: the section about a lost root key does not say %s", lang, want)
		}
	}
	key3, mediumA := lossPageBlocks(t, lang, section)
	names := strings.NewReplacer("root-3-new", "root-1-new", "root-3.key", "root-1.key", "/media/newB2", "/media/A2", "/media/newB", "/media/A")
	key1 := lossBlocks{
		rotate: "./ctrlz-root keygen --out root-1-new.key\n" +
			"./ctrlz-root rotate --root root/root.json --key /media/A/root-2.key --key /media/B/root-3.key --replace-root OLD_ID_1=root-1-new.key.pub --out root-2.json\n",
		copy: names.Replace(key3.copy), delete: names.Replace(key3.delete), winCopy: names.Replace(key3.winCopy), winDelete: names.Replace(key3.winDelete),
	}
	return []loss{
		{name: "root key 3", blocks: key3, replaced: []int{3}, lost: []string{"B"}, newMedia: []string{"newB", "newB2"},
			newKeys: map[string]string{"root-3-new.key": "root-3.key"}},
		{name: "medium A", blocks: mediumA, replaced: []int{1, 2}, lost: []string{"A"}, newMedia: []string{"newA", "newA2"},
			newKeys: map[string]string{"root-1-new.key": "root-1.key", "root-2-new.key": "root-2.key", "catalog_offline_new.key": "catalog_offline.key"}, codeEnds: true},
		{name: "root key 1", blocks: key1, replaced: []int{1}, lost: []string{"A/root-1.key", "A2/root-1.key"}, newMedia: []string{"A", "A2"},
			newKeys: map[string]string{"root-1-new.key": "root-1.key"}, codeEnds: true},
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

// replaceTheLostKey makes a root by the root page, signs a node manifest with it as the pages say, loses what the case loses
// and runs the commands of the case up to the new root. It judges that root and leaves the new media empty and in place.
func replaceTheLostKey(t *testing.T, content, lang string, c loss) (dir string) {
	t.Helper()
	dir = ceremony(t, content, lang)
	mediaAfterStep6(t)
	signWithTheMedia(t, "node", "before.json", "--key", "media/A/root-1.key", "--key", "media/A/root-2.key")
	old := []string{publicID(t, "root/root-1.key.pub"), publicID(t, "root/root-2.key.pub"), publicID(t, "root/root-3.key.pub")}
	offline := publicID(t, "catalog_offline.key.pub")
	for _, l := range c.lost {
		if err := os.RemoveAll(filepath.Join("media", filepath.FromSlash(l))); err != nil {
			t.Fatal(err)
		}
	}
	here := strings.NewReplacer("/media/", filepath.ToSlash(dir)+"/media/", "OLD_ID_1", old[0], "OLD_ID_2", old[1], "OLD_ID_3", old[2]).Replace
	for _, line := range strings.Split(c.blocks.rotate, "\n") {
		args, ok := strings.CutPrefix(line, "./ctrlz-root ")
		if !ok {
			continue
		}
		if code, msg := asProgram(t, append(strings.Fields(here(args)), "--i-understand-online")...); code != 0 {
			t.Fatalf("%s: %s: %q: exit %d, %q", lang, c.name, line, code, msg)
		}
	}
	base, err := trust.ReadRootFile(filepath.Join("root", trust.RootFile))
	if err != nil {
		t.Fatal(err)
	}
	env, err := trust.ReadEnvelopeFile("root-2.json")
	if err != nil {
		t.Fatalf("%s: %s: %v", lang, c.name, err)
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

// newKeyContents is what the new private keys hold, read before any block may delete them.
func newKeyContents(t *testing.T, c loss) map[string][]byte {
	t.Helper()
	out := map[string][]byte{}
	for onMachine := range c.newKeys {
		out[onMachine] = contentOf(t, onMachine)
	}
	return out
}

// judgeNewKeys holds the machine and the media to what the delete block must leave: with all well, no new private key on the
// machine and each on both new media with the public root files; otherwise every one still on the machine.
func judgeNewKeys(t *testing.T, what string, c loss, keys map[string][]byte, stay bool, said string) {
	t.Helper()
	for onMachine, b := range keys {
		_, err := os.Stat(onMachine)
		if stay {
			if err != nil {
				t.Errorf("%s: %s is gone from the machine although its copies are not all good; the block said %q", what, onMachine, said)
			}
			continue
		}
		if !os.IsNotExist(err) {
			t.Errorf("%s: %s is still on the machine: %v; the block said %q", what, onMachine, err, said)
		}
		for _, m := range c.newMedia {
			if !bytes.Equal(contentOf(t, filepath.Join("media", m, c.newKeys[onMachine])), b) {
				t.Errorf("%s: medium %s does not hold %s as %s", what, m, onMachine, c.newKeys[onMachine])
			}
		}
	}
	if stay {
		return
	}
	for _, m := range c.newMedia {
		for on, f := range map[string]string{"root/root.json": "root.json", "root-2.json": "root-2.json"} {
			if !bytes.Equal(contentOf(t, filepath.Join("media", m, f)), contentOf(t, on)) {
				t.Errorf("%s: medium %s does not hold %s", what, m, f)
			}
		}
	}
	// A later command names catalog_offline.key.pub: after medium A it has to be the new key and not the stolen one.
	if _, ok := c.newKeys["catalog_offline_new.key"]; ok {
		if got, want := publicID(t, "catalog_offline.key.pub"), publicID(t, "catalog_offline_new.key.pub"); got != want {
			t.Errorf("%s: catalog_offline.key.pub on the machine still names the stolen key", what)
		}
	}
}

// newKeyDamages is what goes wrong with the new media.
func newKeyDamages(c loss) []damage {
	spoilt := c.newMedia[1] + "/"
	for _, onMedia := range c.newKeys {
		if strings.HasPrefix(onMedia, "root-") {
			spoilt = c.newMedia[1] + "/" + onMedia
			break
		}
	}
	return []damage{
		{name: "both new media are there"},
		{name: "the first new medium is missing", missing: c.newMedia[0]},
		{name: "the second new medium is missing", missing: c.newMedia[1]},
		{name: "nothing is mounted on the second", unmounted: c.newMedia[1], linuxOnly: true},
		{name: "a copy differs", spoilt: spoilt},
	}
}

// The section about a lost or stolen root key, run on a root made by the root page: the commands that replace the keys, then
// the copy and delete blocks with a medium missing, unmounted or holding another file, then the signatures with the new media.
// Mutations caught: a command with too few signers for the old or the new set; a stolen key that stays; a new private key that
// no block copies, or one deleted without two checked copies; a copy written into a folder with nothing mounted on it; a new
// key under a name the later commands do not read; the stolen public half left under the name they do read; the page no longer
// saying that releases signed before stop verifying.
func TestTheCompromisePageReplacesRootKeys(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Fatalf("bash is needed to run the copy commands of the page: %v", err)
	}
	for _, lang := range []string{"en", "fa"} {
		for _, c := range losses(t, content, lang) {
			// One language runs every damage; the blocks of the two are the same bytes or this would fail in the other too.
			damages := newKeyDamages(c)
			if lang == "fa" {
				damages = damages[:1]
			}
			for _, d := range damages {
				what := lang + ": " + c.name + ": " + d.name
				dir := replaceTheLostKey(t, content, lang, c)
				paste := func(block string) string {
					block = strings.ReplaceAll(block, "/media/", filepath.ToSlash(dir)+"/media/")
					out, _ := exec.Command(sh, "-c", findmntStub+block).CombinedOutput()
					return string(out)
				}
				keys := newKeyContents(t, c)
				d.before(t, dir)
				paste(c.blocks.copy)
				if d.missing+d.unmounted != "" {
					for onMachine, b := range keys {
						for _, m := range c.newMedia {
							if got, err := os.ReadFile(filepath.Join("media", m, c.newKeys[onMachine])); err == nil && bytes.Equal(got, b) {
								t.Errorf("%s: %s was copied to %s although a new medium is not mounted", what, onMachine, m)
							}
						}
					}
				}
				d.afterCopy(t, dir)
				out := paste(c.blocks.delete)
				if strings.Contains(out, "deleted") == d.keysStay() {
					t.Errorf("%s: the block said %q", what, out)
				}
				judgeNewKeys(t, what, c, keys, d.keysStay(), out)
				if d.keysStay() || !c.codeEnds || t.Failed() {
					continue
				}
				// The new release of the page, signed with the new media.
				m := "media/" + c.newMedia[0] + "/"
				signWithTheMedia(t, "node", "after.json", "--chain", "root-2.json", "--key", m+"root-1.key", "--key", m+"root-2.key")
				signWithTheMedia(t, "filters", "after-filters.json", "--chain", "root-2.json", "--key", m+"catalog_offline.key")
			}
		}
	}
}

// The Windows blocks of the same section, with folders for the drive letters of the two new media.
// Mutations caught: as above, for PowerShell, in which a pasted line goes on after a failed one.
func TestTheCompromisePageWindowsBlocksKeepTheNewKeys(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	ps := powerShell(t)
	for _, lang := range []string{"en", "fa"} {
		for _, c := range losses(t, content, lang) {
			damages := newKeyDamages(c)
			// Every start of PowerShell is slow: the other language runs the case of medium A once.
			if lang == "fa" {
				if c.name != "medium A" {
					continue
				}
				damages = damages[:1]
			}
			for _, d := range damages {
				if d.linuxOnly || d.missing == c.newMedia[0] {
					continue
				}
				what := lang + ": " + c.name + ": " + d.name
				dir := replaceTheLostKey(t, content, lang, c)
				paste := func(block string) string {
					for i, letter := range []string{"E:", "F:"} {
						block = strings.ReplaceAll(block, "'"+letter+"'", "'"+filepath.Join(dir, "media", c.newMedia[i])+"'")
					}
					return pastePowerShell(ps, block)
				}
				keys := newKeyContents(t, c)
				d.before(t, dir)
				first := paste(c.blocks.winCopy)
				d.afterCopy(t, dir)
				out := paste(c.blocks.winDelete)
				judgeNewKeys(t, what, c, keys, d.keysStay(), first+out)
			}
		}
	}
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

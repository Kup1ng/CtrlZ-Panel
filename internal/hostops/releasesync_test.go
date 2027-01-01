package hostops

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The Compose file is what binds the release directory, so the list step 2 works from is read against it. Mutation: a bind mount added to
// docker-compose.yml, or a service added to one, without releaseMounts: a repeat install would replace the file and leave that container on
// the old one. A service of the list that host-compose.sh refuses is TestHostComposeKeyVerbs' own.
func TestReleaseMountsAreThoseOfTheComposeFile(t *testing.T) {
	var file struct {
		Services map[string]struct {
			Volumes []any `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(repoText(t, "deploy/compose/docker-compose.yml")), &file); err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for name, s := range file.Services {
		for _, v := range s.Volumes {
			var src string
			switch v := v.(type) {
			case string:
				src, _, _ = strings.Cut(v, ":")
			case map[string]any:
				src, _ = v["source"].(string)
			}
			if strings.HasPrefix(src, ".") {
				p := path.Join("deploy/compose", src)
				got[p] = append(got[p], name)
			}
		}
	}
	want := map[string][]string{}
	for _, m := range releaseMounts() {
		want[m.Path] = slices.Clone(m.Services)
	}
	for _, m := range []map[string][]string{got, want} {
		for _, s := range m {
			slices.Sort(s)
		}
	}
	if !maps.EqualFunc(got, want, slices.Equal[[]string]) {
		t.Errorf("the Compose file binds %v\nreleaseMounts says %v", got, want)
	}
}

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for name, c := range files {
		writeAt(t, filepath.Join(root, filepath.FromSlash(name)), c)
	}
}

// treeText is every entry under root with the content of each file.
func treeText(t *testing.T, root string) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == root {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		if d.IsDir() {
			out[filepath.ToSlash(rel)+"/"] = ""
			return nil
		}
		b, err := os.ReadFile(p)
		out[filepath.ToSlash(rel)] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func stat(t *testing.T, root, name string) os.FileInfo {
	t.Helper()
	fi, err := os.Stat(filepath.Join(root, filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	// Windows reads the identity of a file only when it is first compared, so it is read now, before a test changes the tree.
	os.SameFile(fi, fi)
	return fi
}

func boundFiles() map[string]string {
	return map[string]string{
		"release.json":                          "r",
		"deploy/compose/docker-compose.yml":     "c",
		"deploy/compose/caddy/Caddyfile":        "caddyfile",
		"deploy/compose/caddy/claim/index.html": "claim page",
		"deploy/compose/postgres/initdb/10.sql": "select 1;",
		"internal/ratelimit/lua/a.lua":          "return 1",
		"deploy/chrony/panel.conf":              "conf",
	}
}

// A repeat install over an undamaged release changes nothing: the directory, the claim directory and every file are the ones the running
// containers bind, no service is owed, and chrony's mark, which no release carries, stays. Mutation: the RemoveAll and Rename of the whole
// directory, a rename of every file, or the mark's directory taken for a stray one.
func TestRepeatOfTheSameReleaseKeepsWhatContainersBind(t *testing.T) {
	kept, fresh := t.TempDir(), t.TempDir()
	writeTree(t, kept, boundFiles())
	writeTree(t, fresh, boundFiles())
	writeTree(t, kept, map[string]string{ntsMarkInRelease: ""})
	bound := []string{"deploy/compose/caddy/claim", "deploy/compose/caddy/claim/index.html", "deploy/compose/caddy/Caddyfile",
		"deploy/compose/postgres/initdb", "deploy/chrony/nts-mark", ntsMarkInRelease}
	before := map[string]os.FileInfo{}
	for _, p := range bound {
		before[p] = stat(t, kept, p)
	}
	changes, err := planTree(fresh, kept)
	if err != nil {
		t.Fatal(err)
	}
	if len(changes) != 0 {
		t.Fatalf("changes for the same release: %v", changes)
	}
	if err := applyTree(fresh, kept, changes); err != nil {
		t.Fatal(err)
	}
	for _, p := range bound {
		if !os.SameFile(before[p], stat(t, kept, p)) {
			t.Errorf("%s is another file than the containers hold", p)
		}
	}
}

// A damaged release is repaired into the files just verified, only the services that bind what was replaced are owed, and a directory that
// holds a mount stays itself. Mutations: a damaged file of the same size kept; a stray file kept (initdb would run it); the directory
// Docker makes for a missing file left in place; a service named for a change outside its mounts.
func TestRepairReplacesWhatDiffersAndNamesTheServices(t *testing.T) {
	for _, c := range []struct {
		name   string
		damage func(t *testing.T, kept string)
		owed   []string
	}{
		{"a file of the same size", func(t *testing.T, kept string) {
			writeTree(t, kept, map[string]string{"deploy/compose/caddy/Caddyfile": "CADDYFILE"})
		}, []string{"caddy"}},
		{"a missing page", func(t *testing.T, kept string) {
			mustRemove(t, filepath.Join(kept, "deploy/compose/caddy/claim/index.html"))
		}, []string{"caddy"}},
		{"a stray file in a bound directory", func(t *testing.T, kept string) {
			writeTree(t, kept, map[string]string{"deploy/compose/postgres/initdb/99.sql": "drop"})
		}, []string{"postgres"}},
		{"a directory where a file belongs", func(t *testing.T, kept string) {
			mustRemove(t, filepath.Join(kept, "internal/ratelimit/lua/a.lua"))
			writeTree(t, kept, map[string]string{"internal/ratelimit/lua/a.lua/x": "x"})
		}, []string{"valkey-admin", "valkey-api"}},
		{"a whole directory gone", func(t *testing.T, kept string) {
			if err := os.RemoveAll(filepath.Join(kept, "deploy/compose")); err != nil {
				t.Fatal(err)
			}
		}, []string{"caddy", "clickhouse", "postgres", "valkey-admin", "valkey-api"}},
		{"a file no container binds", func(t *testing.T, kept string) {
			writeTree(t, kept, map[string]string{"release.json": "x", "deploy/chrony/panel.conf": "x", "stray": "s"})
		}, nil},
	} {
		t.Run(c.name, func(t *testing.T) {
			kept, fresh := t.TempDir(), t.TempDir()
			writeTree(t, kept, boundFiles())
			writeTree(t, fresh, boundFiles())
			want := treeText(t, fresh)
			compose := stat(t, kept, "release.json")
			claim, claimErr := os.Stat(filepath.Join(kept, "deploy/compose/caddy/claim"))
			if claimErr == nil {
				os.SameFile(claim, claim)
			}
			c.damage(t, kept)
			changes, err := planTree(fresh, kept)
			if err != nil {
				t.Fatal(err)
			}
			if got := servicesToRemount(changes); !slices.Equal(got, c.owed) {
				t.Errorf("owed %v, want %v (changes %v)", got, c.owed, changes)
			}
			if err := applyTree(fresh, kept, changes); err != nil {
				t.Fatal(err)
			}
			if got := treeText(t, kept); !maps.Equal(got, want) {
				t.Errorf("the repaired tree is %v\nwant %v", got, want)
			}
			if c.name != "a file no container binds" && !os.SameFile(compose, stat(t, kept, "release.json")) {
				t.Error("a file that was right became another file")
			}
			// The claim directory stays itself in every repair that did not take it away.
			if claimErr == nil && c.name != "a whole directory gone" && !os.SameFile(claim, stat(t, kept, "deploy/compose/caddy/claim")) {
				t.Error("the claim directory became another directory")
			}
		})
	}
}

// A directory of the kept release that is a link to a good copy elsewhere is made a directory again, with its files: what is seen through
// the link is not taken for what the directory holds. Mutation: the files below looked at through the link and left out of the plan.
func TestALinkWhereADirectoryBelongsIsReplacedWithItsFiles(t *testing.T) {
	kept, fresh, elsewhere, full := t.TempDir(), t.TempDir(), t.TempDir(), t.TempDir()
	for _, root := range []string{kept, fresh, full} {
		writeTree(t, root, boundFiles())
	}
	writeTree(t, elsewhere, map[string]string{"index.html": "claim page"})
	claim := filepath.Join(kept, "deploy", "compose", "caddy", "claim")
	if err := os.RemoveAll(claim); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(elsewhere, claim); err != nil {
		t.Skipf("this OS cannot make the link: %v", err)
	}
	changes, err := planTree(fresh, kept)
	if err != nil {
		t.Fatal(err)
	}
	if err := applyTree(fresh, kept, changes); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(claim); err != nil || !fi.IsDir() {
		t.Fatalf("the claim path is not a directory: %v %v", fi, err)
	}
	if got, want := treeText(t, kept), treeText(t, full); !maps.Equal(got, want) {
		t.Errorf("%v\nwant %v", got, want)
	}
	if _, err := os.Stat(filepath.Join(elsewhere, "index.html")); err != nil {
		t.Errorf("the repair removed what the link named: %v", err)
	}
}

// A run cut after any number of its changes is finished by the next: each file is whole at every point, and what is left is planned again.
// Mutation: a change that needs an earlier one of the same run to be planned (a child before its parent).
func TestACutRepairIsFinishedByTheNextRun(t *testing.T) {
	old := map[string]string{"deploy/compose/caddy/Caddyfile": "old", "deploy/compose/caddy/claim": "a file where the directory belongs", "stray": "s"}
	for cut := 0; cut < 12; cut++ {
		kept, fresh, again := t.TempDir(), t.TempDir(), t.TempDir()
		writeTree(t, kept, old)
		writeTree(t, fresh, boundFiles())
		writeTree(t, again, boundFiles())
		changes, err := planTree(fresh, kept)
		if err != nil {
			t.Fatal(err)
		}
		if err := applyTree(fresh, kept, changes[:min(cut, len(changes))]); err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		rest, err := planTree(again, kept)
		if err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		if err := applyTree(again, kept, rest); err != nil {
			t.Fatalf("cut %d: %v", cut, err)
		}
		full := t.TempDir()
		writeTree(t, full, boundFiles())
		if got, want := treeText(t, kept), treeText(t, full); !maps.Equal(got, want) {
			t.Errorf("cut %d: %v\nwant %v", cut, got, want)
		}
	}
}

// The debt is on disk before a file changes, grows with a second run, and takes no other word to a command line. Step 5 pays it before
// `up` and forgets it only when the stack is healthy. Mutations: the file written after the change or not merged; removed before `up`
// ended well; a word of the file passed on unchecked; no fallback for a script without the verb.
func TestStep5MakesTheOwedContainersAgain(t *testing.T) {
	for _, c := range []struct {
		name  string
		errs  map[string]error
		calls []string
		fails bool
		paid  bool
	}{
		{name: "healthy", calls: []string{"remount caddy postgres", "up 300"}, paid: true},
		{name: "a script without the verb", errs: map[string]error{"remount": &ExitError{Name: "sh", Code: 2}},
			calls: []string{"remount caddy postgres", "stop", "up 300"}, paid: true},
		{name: "the remount fails", errs: map[string]error{"remount": &ExitError{Name: "sh", Code: 1}},
			calls: []string{"remount caddy postgres"}, fails: true},
		{name: "the stack is not healthy", errs: map[string]error{"up": &ExitError{Name: "sh", Code: 1}},
			calls: []string{"remount caddy postgres", "up 300"}, fails: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scratchPaths(t)
			comp := &fakeComposer{errs: c.errs}
			env := InstallEnv{Run: &shRunner{}, Compose: comp, Out: &bytes.Buffer{}, Paths: p, Now: time.Now, PollEvery: time.Minute, Sleep: func(time.Duration) {}}
			if err := oweRemount(p.HostTool.StateDir, []string{"postgres"}); err != nil {
				t.Fatal(err)
			}
			if err := oweRemount(p.HostTool.StateDir, []string{"caddy"}); err != nil {
				t.Fatal(err)
			}
			marker := filepath.Join(p.HostTool.StateDir, remountOwedFile)
			b, err := os.ReadFile(marker)
			if err != nil {
				t.Fatal(err)
			}
			writeAt(t, marker, string(b)+"--build\nmigrate\n")
			err = (&installRun{env: env}).step5(context.Background())
			if (err != nil) != c.fails {
				t.Fatalf("err %v", err)
			}
			var calls []string
			for _, call := range comp.calls {
				calls = append(calls, strings.Join(call, " "))
			}
			if !slices.Equal(calls, c.calls) {
				t.Errorf("calls %q, want %q", calls, c.calls)
			}
			if _, err := os.Stat(marker); errors.Is(err, os.ErrNotExist) != c.paid {
				t.Errorf("the debt is paid: %v, want %v", errors.Is(err, os.ErrNotExist), c.paid)
			}
		})
	}
}

// Step 2 records the debt for a panel in use and for one whose release directory is gone, and none on a host with no `current` yet.
// Mutation: the debt left out when the directory has to be made again, or written for a first install.
func TestStep2OwesOnlyWhatAContainerCanHold(t *testing.T) {
	for _, c := range []struct {
		name      string
		installed bool
		dir       bool
		damaged   bool
		owed      []string
	}{
		{name: "a first install"},
		{name: "a repeat", installed: true, dir: true},
		{name: "a repair of the Caddyfile", installed: true, dir: true, damaged: true, owed: []string{"caddy"}},
		{name: "no release directory left", installed: true, owed: releaseMountServices()},
		{name: "a directory of an install cut before the link", dir: true, damaged: true},
	} {
		t.Run(c.name, func(t *testing.T) {
			p := scratchPaths(t)
			s := &installRun{env: InstallEnv{Paths: p, Out: &bytes.Buffer{}}, relDir: filepath.Join(p.Opt, "releases", "26.12.0")}
			fresh := filepath.Join(p.Opt, "releases", ".unpack-1")
			writeTree(t, fresh, boundFiles())
			if c.dir {
				writeTree(t, s.relDir, boundFiles())
				if c.damaged {
					writeTree(t, s.relDir, map[string]string{"deploy/compose/caddy/Caddyfile": "damaged"})
				}
			}
			if err := s.placeRelease(fresh, c.installed); err != nil {
				t.Fatal(err)
			}
			if got := readRemountOwed(p.HostTool.StateDir); !slices.Equal(got, c.owed) {
				t.Errorf("owed %v, want %v", got, c.owed)
			}
			full := t.TempDir()
			writeTree(t, full, boundFiles())
			if got, want := treeText(t, s.relDir), treeText(t, full); !maps.Equal(got, want) {
				t.Errorf("%v\nwant %v", got, want)
			}
		})
	}
}

// The release directory itself is made 0755 again by a repeat, and a first install leaves it so too. It stays the same directory, so no
// service is owed. Mutations: the root left out of the repair, as planTree leaves it out; a repair that makes the directory again; the
// 0700 of MkdirTemp carried over.
func TestStep2SetsTheModeOfTheReleaseDirectory(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes mean nothing here")
	}
	for _, c := range []struct {
		name string
		mode os.FileMode // of the directory before; 0 is a first install
	}{{name: "a first install"}, {name: "writable by all", mode: 0o777}, {name: "writable by the group", mode: 0o775}, {name: "closed", mode: 0o700}} {
		t.Run(c.name, func(t *testing.T) {
			p := scratchPaths(t)
			s := &installRun{env: InstallEnv{Paths: p, Out: &bytes.Buffer{}}, relDir: filepath.Join(p.Opt, "releases", "26.12.0")}
			fresh := filepath.Join(p.Opt, "releases", ".unpack-1")
			writeTree(t, fresh, boundFiles())
			if err := os.Chmod(fresh, 0o700); err != nil {
				t.Fatal(err)
			}
			var before os.FileInfo
			if c.mode != 0 {
				writeTree(t, s.relDir, boundFiles())
				if err := os.Chmod(s.relDir, c.mode); err != nil {
					t.Fatal(err)
				}
				before = stat(t, s.relDir, ".")
			}
			if err := s.placeRelease(fresh, c.mode != 0); err != nil {
				t.Fatal(err)
			}
			after := stat(t, s.relDir, ".")
			if got := after.Mode().Perm(); got != 0o755 {
				t.Errorf("the release directory is %v, want 0755", got)
			}
			if before != nil && !os.SameFile(before, after) {
				t.Error("the release directory became another directory")
			}
			if got := readRemountOwed(p.HostTool.StateDir); len(got) != 0 {
				t.Errorf("owed %v for a mode alone", got)
			}
		})
	}
}

// A repeat closes the directories inside the release and above it too, and a file that others could write becomes a new file, which a handle
// they opened before does not reach. Chrony's mark and its directory, which no release carries, are closed with the rest. Mutations:
// closeTree left out; a writable file only chmod'ed; the mark left as it was; ownDir widening a directory that is closed further.
func TestARepeatClosesWhatOthersCouldWrite(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("file modes mean nothing here")
	}
	p := scratchPaths(t)
	s := &installRun{env: InstallEnv{Paths: p, Out: &bytes.Buffer{}}, relDir: filepath.Join(p.Opt, "releases", "26.12.0")}
	fresh := filepath.Join(p.Opt, "releases", ".unpack-1")
	files := boundFiles()
	files["scripts/host-compose.sh"] = "#!/bin/sh"
	writeTree(t, fresh, files)
	writeTree(t, s.relDir, files)
	writeTree(t, s.relDir, map[string]string{ntsMarkInRelease: ""})
	// The modes an unpack sets, whatever the umask of the test is.
	for _, root := range []string{fresh, s.relDir} {
		if err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return errors.Join(err, os.Chmod(p, 0o755))
			}
			return os.Chmod(p, 0o644)
		}); err != nil {
			t.Fatal(err)
		}
	}
	at := func(name string) string { return filepath.Join(s.relDir, filepath.FromSlash(name)) }
	open := map[string]os.FileMode{"scripts": 0o777, "scripts/host-compose.sh": 0o666, "deploy/chrony/nts-mark": 0o777, ntsMarkInRelease: 0o666}
	for name, mode := range open {
		if err := os.Chmod(at(name), mode); err != nil {
			t.Fatal(err)
		}
	}
	script, dir := stat(t, s.relDir, "scripts/host-compose.sh"), stat(t, s.relDir, "scripts")
	if err := s.placeRelease(fresh, true); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]os.FileMode{"scripts": 0o755, "scripts/host-compose.sh": 0o644, "deploy/chrony/nts-mark": 0o755, ntsMarkInRelease: 0o644} {
		if got := stat(t, s.relDir, name).Mode().Perm(); got != want {
			t.Errorf("%s is %v, want %v", name, got, want)
		}
	}
	if os.SameFile(script, stat(t, s.relDir, "scripts/host-compose.sh")) {
		t.Error("a file that others could write is still the file they hold")
	}
	if !os.SameFile(dir, stat(t, s.relDir, "scripts")) {
		t.Error("the directory became another directory")
	}

	// A link where deploy/chrony was leads no chmod out of the release. Mutation: the mark's parents not looked at.
	outside := t.TempDir()
	if err := errors.Join(os.Mkdir(filepath.Join(outside, "nts-mark"), 0o700), os.RemoveAll(at("deploy/chrony")), os.Symlink(outside, at("deploy/chrony"))); err != nil {
		t.Fatal(err)
	}
	again := filepath.Join(p.Opt, "releases", ".unpack-2")
	writeTree(t, again, files)
	if err := closeTree(again, s.relDir); err != nil {
		t.Fatal(err)
	}
	if got := stat(t, outside, "nts-mark").Mode().Perm(); got != 0o700 {
		t.Errorf("a directory outside the release became %v", got)
	}

	above := filepath.Join(t.TempDir(), "opt")
	for mode, want := range map[os.FileMode]os.FileMode{0o777: 0o755, 0o775: 0o755, 0o700: 0o700} {
		if err := errors.Join(os.MkdirAll(above, 0o755), os.Chmod(above, mode), ownDir(above)); err != nil {
			t.Fatal(err)
		}
		if got := stat(t, above, ".").Mode().Perm(); got != want {
			t.Errorf("a directory above the release of %v became %v, want %v", mode, got, want)
		}
	}
}

func mustRemove(t *testing.T, p string) {
	t.Helper()
	if err := os.Remove(p); err != nil {
		t.Fatal(err)
	}
}

package hostops

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// releaseCompose puts the release's own .env.example and profile files under the current release of a scratch tree.
func releaseCompose(t *testing.T, env InstallEnv) {
	t.Helper()
	dir := filepath.Join(env.Paths.Opt, "current", "deploy", "compose")
	files := []string{".env.example"}
	for _, p := range hostcheck.Profiles() {
		files = append(files, filepath.Join("profiles", p+".env"))
	}
	for _, f := range files {
		b, err := os.ReadFile(filepath.Join("..", "..", "deploy", "compose", f))
		if err != nil {
			t.Fatal(err)
		}
		if err := mkdirWrite(filepath.Join(dir, f), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The compose.env of `install` and `install --restore` on a new server takes the profile of the memory, or a smaller one named by
// --profile. The 5925 MiB of the owner's panel server is mini: before it, that server could not be rebuilt at all (T-570).
//
// Mutations: the choice of composeEnv back to "small below 12 GiB"; --profile taken without the memory; the profile file of
// another name read.
func TestAFreshComposeEnvTakesTheProfileTheMemoryAllows(t *testing.T) {
	for _, c := range []struct {
		name, flag, want string
		mem              int64
	}{
		{"the owner's panel server", "", "mini", 5925 << 10},
		{"the floor", "", "mini", hostcheck.MiniMinMemKiB},
		{"under small", "", "mini", hostcheck.MinMemKiB - 1},
		{"small", "", "small", hostcheck.MinMemKiB},
		{"under standard", "", "small", hostcheck.StandardMinMemKiB - 1},
		{"standard", "", "standard", hostcheck.StandardMinMemKiB},
		{"a smaller one on a large server", "mini", "mini", hostcheck.StandardMinMemKiB},
	} {
		t.Run(c.name, func(t *testing.T) {
			env := InstallEnv{Paths: scratchPaths(t), MemKiB: c.mem}
			releaseCompose(t, env)
			text, err := (&installRun{cfg: InstallConfig{Profile: c.flag}, env: env}).composeEnv(HostFile{})
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(text, "\nCTRLZ_PROFILE="+c.want+"\n") || strings.Count(text, "\nCTRLZ_PROFILE=") != 1 {
				t.Errorf("want the profile %s:\n%s", c.want, text)
			}
		})
	}
	env := InstallEnv{Paths: scratchPaths(t), MemKiB: 5925 << 10}
	releaseCompose(t, env)
	if _, err := (&installRun{cfg: InstallConfig{Profile: "small"}, env: env}).composeEnv(HostFile{}); err == nil {
		t.Error("--profile small was taken on 5925 MiB")
	}
}

// A compose.env that is there keeps its profile: the test panel runs small on 5925 MiB, and a repair install over it must not
// shrink it to mini or refuse it.
//
// Mutations: keptProfile answering "" always; the first line taken instead of the last; a name that is no profile kept.
func TestAComposeEnvThatIsThereKeepsItsProfile(t *testing.T) {
	env := InstallEnv{Paths: scratchPaths(t), MemKiB: 5925 << 10}
	releaseCompose(t, env)
	path := filepath.Join(env.Paths.Etc, "compose.env")
	for text, want := range map[string]string{
		"CTRLZ_PROFILE=small\n":                        "small",
		"CTRLZ_PROFILE=standard\r\nMEM_API=1g\r\n":     "standard",
		"CTRLZ_PROFILE=small\nCTRLZ_PROFILE=mini\n":    "mini",
		"CTRLZ_PROFILE=huge\n":                         "",
		"MEM_API=256m\n":                               "",
		"# CTRLZ_PROFILE=small\nCTRLZ_HUB_HOST=a.ir\n": "",
	} {
		if err := mkdirWrite(path, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		if got := keptProfile(path); got != want {
			t.Errorf("%q: kept %q, want %q", text, got, want)
		}
	}
	if err := mkdirWrite(path, []byte("CTRLZ_PROFILE=small\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	text, err := (&installRun{cfg: InstallConfig{}, env: env}).composeEnv(HostFile{})
	if err != nil || !strings.Contains(text, "\nCTRLZ_PROFILE=small\n") {
		t.Errorf("a server that runs small on 5925 MiB: %v\n%s", err, text)
	}
}

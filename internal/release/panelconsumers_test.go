package release

import (
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// composeFileArg finds the files a script hands Compose with -f.
var composeFileArg = regexp.MustCompile(`(?:^|\s)-f\s+([A-Za-z0-9._-]+\.ya?ml)`)

// The builder and the readers of a release are far apart: BuildPanel places a file, and a host script or the host tool opens it by a path of its
// own. TestBuildPanelTree compares the tree with a list the builder's author wrote, so both could be wrong together, and were: release.yml sat at
// the root while every reader opened deploy/compose/release.yml, so install step 5 failed on every real bundle. This test takes the paths from the
// readers instead: each script of the built tree, run from deploy/compose as it runs on a host, must find every file it gives Compose.
//
// Mutation: put release.yml (or any file a script names with -f) anywhere else in BuildPanel.
func TestEveryComposeFileAReaderNamesIsInTheBuiltPanel(t *testing.T) {
	f := newPanelFixture(t)
	if _, err := BuildPanel(f.o); err != nil {
		t.Fatal(err)
	}
	scripts, err := filepath.Glob(filepath.Join(f.o.Out, "scripts", "*.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// The upgrade script is embedded in the host tool and not in the tree, but it runs in the same directory of the same tree.
	scripts = append(scripts, filepath.Join("..", "hostops", "upgradescript", "host-upgrade.sh"))
	// Which scripts were seen to name the release file, so a change of how a script spells its Compose call cannot empty the test.
	named := map[string]bool{}
	for _, s := range scripts {
		body, err := os.ReadFile(s)
		if err != nil {
			t.Fatal(err)
		}
		for _, line := range strings.Split(string(body), "\n") {
			line = strings.TrimSpace(line)
			if strings.HasPrefix(line, "#") || !strings.Contains(line, "compose") {
				continue
			}
			for _, m := range composeFileArg.FindAllStringSubmatch(line, -1) {
				if m[1] == "release.yml" {
					named[filepath.Base(s)] = true
				}
				want := path.Join("deploy/compose", m[1])
				if _, err := os.Stat(filepath.Join(f.o.Out, filepath.FromSlash(want))); err != nil {
					t.Errorf("%s gives Compose -f %s, and the built release has no %s", filepath.Base(s), m[1], want)
				}
			}
		}
	}
	for _, s := range []string{"host-compose.sh", "host-backup.sh", "host-rehearsal.sh", "host-upgrade.sh", "domain-apply.sh"} {
		if !named[s] {
			t.Errorf("%s names no release.yml in a Compose call: this test no longer reads what that script reads", s)
		}
	}
	// The host tool's own reader (the rehearsal of a machine with no panel, J4-D1).
	if img, err := ServiceImage(f.o.Out, "admin", "26.12.1"); err != nil || img != "ctrlz/panel:26.12.1" {
		t.Errorf("ServiceImage on the built release: %q, %v", img, err)
	}
}

package pull

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The unit's command line carries what the operator typed, so every part is held to an alphabet systemd reads as itself.
//
// Mutation: dropping one of the checks, so that a `%` is expanded by systemd, a space splits an argument, or a relative path is looked
// up from / by the timer; or an ExecStart that lacks an argument the pull needs.
func TestTheUnitCommandTakesPlainArgumentsOnly(t *testing.T) {
	good := Schedule{From: "panel.example.net", Dir: "/srv/copy", VerifyKey: "/root/verify.pub", Key: "/root/.ssh/ctrlz-pull", KnownHosts: "/root/.ssh/ctrlz-known"}
	line, err := good.execStart("/usr/local/sbin/ctrlz")
	want := "/usr/local/sbin/ctrlz backup pull --from panel.example.net --dir /srv/copy --verify-key /root/verify.pub --key /root/.ssh/ctrlz-pull --known-hosts /root/.ssh/ctrlz-known"
	if err != nil || line != want {
		t.Fatalf("%q, %v", line, err)
	}
	for name, change := range map[string]func(*Schedule){
		"a specifier":       func(s *Schedule) { s.Dir = "/srv/%h" },
		"a space":           func(s *Schedule) { s.Dir = "/srv/my copy" },
		"a variable":        func(s *Schedule) { s.Key = "/root/$KEY" },
		"a relative path":   func(s *Schedule) { s.VerifyKey = "verify.pub" },
		"a second line":     func(s *Schedule) { s.KnownHosts = "/root/known\nExecStartPost=/bin/true" },
		"an option as host": func(s *Schedule) { s.From = "-oProxyCommand" },
		"two hosts":         func(s *Schedule) { s.From = "a b" },
	} {
		s := good
		change(&s)
		if _, err := s.execStart("/usr/local/sbin/ctrlz"); err == nil {
			t.Errorf("%s was taken", name)
		}
	}
}

// Mutation: installing the pull on the panel server, where it protects nothing and would replace the release's host tool.
func TestInstallRefusesThePanelServer(t *testing.T) {
	d := t.TempDir()
	marker := filepath.Join(d, "compose.env")
	if err := os.WriteFile(marker, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	p := InstallPaths{Self: marker, Tool: filepath.Join(d, "ctrlz"), UnitDir: filepath.Join(d, "units"), PanelMarker: marker}
	err := Install(context.Background(), nil, p, Schedule{})
	if err == nil || !strings.Contains(err.Error(), "panel server") {
		t.Fatalf("%v", err)
	}
	for _, f := range []string{p.Tool, p.UnitDir} {
		if _, err := os.Lstat(f); err == nil {
			t.Errorf("wrote %s", f)
		}
	}
}

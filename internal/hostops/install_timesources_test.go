package hostops

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// servers are the `server` lines of chrony.conf.
func servers(t *testing.T, file string) []string {
	t.Helper()
	b, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(l, "server ") {
			out = append(out, l)
		}
	}
	return out
}

// Step 4 of a repeat install writes chrony.conf again. Without --ntp the sources of the earlier install stay, --ntp replaces them and
// `--ntp none` is the one way to have none. Mutations: the file written from the flag alone; the sources kept although new ones or none
// were asked for; a line's options lost; the lines of a file that is not ours carried into ours.
func TestRepeatInstallKeepsTheTimeSources(t *testing.T) {
	p := scratchPaths(t)
	cur := filepath.Join(p.Opt, "current")
	writeTree(t, cur, map[string]string{
		"deploy/chrony/panel.conf":             "local stratum 10 orphan\n",
		"deploy/compose/.env.example":          "A=1\n",
		"deploy/compose/profiles/mini.env":     "CTRLZ_PROFILE=mini\n",
		"deploy/compose/profiles/small.env":    "CTRLZ_PROFILE=small\n",
		"deploy/compose/profiles/standard.env": "CTRLZ_PROFILE=standard\n",
	})
	writeAt(t, p.EtcGroup, "_chrony:x:111:\n")
	chrony := filepath.Join(p.Chrony, "chrony.conf")
	// The file of the distribution, before the first install.
	writeAt(t, chrony, "server ntp.ubuntu.example iburst\n")
	out := &bytes.Buffer{}
	step := func(ntp ...string) []string {
		t.Helper()
		out.Reset()
		s := &installRun{cfg: InstallConfig{NTP: ntp}, env: InstallEnv{Run: &shRunner{}, Out: out, Paths: p, MemKiB: hostcheck.MinMemKiB,
			Chown: func(string, int, int) error { return nil }}}
		if err := s.dirsAndEnv(context.Background(), HostFile{}); err != nil {
			t.Fatal(err)
		}
		return servers(t, chrony)
	}
	for _, c := range []struct {
		name string
		ntp  []string
		want []string
		said string
	}{
		{name: "a first install without --ntp"},
		{name: "--ntp", ntp: []string{"a.example", "b.example"}, want: []string{"server a.example iburst", "server b.example iburst"}},
		{name: "a repeat without --ntp", want: []string{"server a.example iburst", "server b.example iburst"}, said: "are kept: a.example, b.example"},
		{name: "a repeat with another", ntp: []string{"c.example"}, want: []string{"server c.example iburst"}},
		{name: "--ntp none", ntp: []string{NTPNone}, said: "are removed"},
		{name: "a repeat after none"},
	} {
		if got := step(c.ntp...); !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", c.name, got, c.want)
		}
		if c.said != "" && !strings.Contains(out.String(), c.said) {
			t.Errorf("%s: the output does not say %q: %s", c.name, c.said, out.String())
		}
	}
	// An operator's option on a line of our file stays with the line.
	writeAt(t, chrony, chronyConfHeader+"server d.example iburst nts\n")
	if got := step(); !slices.Equal(got, []string{"server d.example iburst nts"}) {
		t.Errorf("a line with an option: %q", got)
	}
}

// `--ntp none,x` is a command line with no meaning. Mutation: a server named `none` written into chrony.conf.
func TestInstallRefusesNoneBesideATimeSource(t *testing.T) {
	out := &bytes.Buffer{}
	env := InstallEnv{Out: out}
	if code := Install(context.Background(), InstallConfig{NTP: []string{"a.example", NTPNone}}, env); code != InstallUsage {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}

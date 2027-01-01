package hostops

import (
	"context"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// sshRun answers the three reads of ReadSSHPorts. An empty socket is an inactive ssh.socket; an empty sshd is a `sshd -T` that fails.
type sshRun struct {
	Runner
	socket, sshd string
}

func (r sshRun) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch name + " " + strings.Join(args, " ") {
	case "systemctl is-active --quiet ssh.socket":
		if r.socket == "" {
			return nil, &ExitError{name, 3}
		}
		return nil, nil
	case "systemctl show ssh.socket --property=Listen":
		return []byte(r.socket), nil
	case "sshd -T":
		if r.sshd == "" {
			return nil, &ExitError{name, 255}
		}
		return []byte(r.sshd), nil
	}
	return nil, &ExitError{name, 127}
}

// Mutations: sshd_config believed where systemd holds the socket; the configuration not read there, so a port that takes effect at the next
// reload is missed; only the first port read; the `port` lines preferred over the listen addresses; a loopback listener counted; an
// unreadable configuration read as "no port".
func TestReadSSHPorts(t *testing.T) {
	const conf22 = "port 22\nlistenaddress [::]:22\nlistenaddress 0.0.0.0:22\n"
	for _, c := range []struct {
		name         string
		socket, sshd string
		ports        []int
		source       string
		unread       bool
		config       []int // where the socket listens: what the configuration names, nil when it was not asked
		configUnread bool
	}{
		{name: "the default", sshd: conf22, ports: []int{22}, source: SSHFromConfig},
		{name: "another port", sshd: "port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\n", ports: []int{2222}, source: SSHFromConfig},
		{name: "two ports", sshd: "port 2222\nport 22\nlistenaddress 0.0.0.0:2222\nlistenaddress 0.0.0.0:22\n", ports: []int{22, 2222}, source: SSHFromConfig},
		{name: "a port on an address", sshd: "port 22\nlistenaddress 203.0.113.7:2200\n", ports: []int{2200}, source: SSHFromConfig},
		{name: "a second port on loopback", sshd: conf22 + "listenaddress 127.0.0.1:6010\nlistenaddress [::1]:6011\n", ports: []int{22}, source: SSHFromConfig},
		{name: "no listen line", sshd: "port 22\nport 2022\n", ports: []int{22, 2022}, source: SSHFromConfig},
		{name: "the socket decides", socket: "Listen=0.0.0.0:2222 (Stream)\nListen=[::]:2222 (Stream)\n", sshd: conf22, ports: []int{2222}, source: SSHFromSocket, config: []int{22}},
		{name: "a port the configuration names and the socket does not yet", socket: "Listen=0.0.0.0:22 (Stream)\nListen=[::]:22 (Stream)\n",
			sshd: "port 2222\nlistenaddress 0.0.0.0:2222\nlistenaddress [::]:2222\n", ports: []int{22}, source: SSHFromSocket, config: []int{2222}},
		{name: "the socket, sshd -T failing", socket: "Listen=0.0.0.0:22 (Stream)\nListen=[::]:22 (Stream)\n", ports: []int{22}, source: SSHFromSocket, configUnread: true},
		{name: "a socket with no TCP address", socket: "Listen=/run/ssh.sock (Stream)\n", sshd: conf22, ports: []int{22}, source: SSHFromConfig},
		{name: "nothing read", unread: true},
		{name: "output that names no port", sshd: "usepam yes\n", unread: true},
	} {
		got, err := ReadSSHPorts(context.Background(), sshRun{socket: c.socket, sshd: c.sshd})
		if (err != nil) != c.unread || !slices.Equal(got.Ports, c.ports) || got.Source != c.source || !slices.Equal(got.ConfigPorts, c.config) || got.ConfigUnread != c.configUnread {
			t.Errorf("%s: %+v %v, want %v %q unread=%v config=%v configUnread=%v", c.name, got, err, c.ports, c.source, c.unread, c.config, c.configUnread)
		}
	}
}

// Step 1 refuses before anything changes, --check as well, and an installed host too; an unreadable configuration is said and refuses
// nothing. Mutations: the SSH refusal left out or placed after step 1; a healthy host stopped because sshd -T failed; silence about
// what was assumed.
func TestInstallRefusesAnSSHPortTheFirewallWouldClose(t *testing.T) {
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	for _, c := range []struct {
		name  string
		facts func(*hostcheck.InstallFacts)
		check bool
		code  int
		said  string
	}{
		{"sshd on 2222", func(f *hostcheck.InstallFacts) { f.SSHPorts, f.SSHSource = []int{2222}, SSHFromConfig }, false, hostcheck.CodeSSHPort, "listens on TCP 2222"},
		{"the same under --check", func(f *hostcheck.InstallFacts) { f.SSHPorts, f.SSHSource = []int{2222}, SSHFromSocket }, true, hostcheck.CodeSSHPort, "ssh.socket"},
		{"a second port beside 22", func(f *hostcheck.InstallFacts) { f.SSHPorts, f.OwnInstalled = []int{22, 2222}, true }, false, hostcheck.CodeSSHPort, "a login on port 2222"},
		{"a port the socket takes at the next reload", func(f *hostcheck.InstallFacts) {
			f.SSHPorts, f.SSHSource, f.SSHConfigPorts = []int{22}, SSHFromSocket, []int{2222}
		}, false, hostcheck.CodeSSHPort, "sshd's configuration (read from sshd -T) names TCP 2222"},
		{"the socket and a configuration that did not read", func(f *hostcheck.InstallFacts) {
			f.SSHPorts, f.SSHSource, f.SSHConfigUnread = []int{22}, SSHFromSocket, true
		}, true, InstallOK, "only what ssh.socket listens on now was checked"},
		{"22 alone", func(f *hostcheck.InstallFacts) { f.SSHPorts = []int{22} }, true, InstallOK, "nothing was changed"},
		{"not readable", func(f *hostcheck.InstallFacts) { f.SSHUnread = true }, true, InstallOK, "TCP 22 is assumed"},
	} {
		facts := goodFacts()
		c.facts(&facts)
		env, out, comp := k.env(t, facts)
		cfg := InstallConfig{Archive: arch, RootFile: k.rootPath, RootHash: k.rootHash, CheckOnly: c.check}
		if code := Install(context.Background(), cfg, env); code != c.code || !strings.Contains(out.String(), c.said) {
			t.Errorf("%s: exit %d, want %d and %q; output: %s", c.name, code, c.code, c.said, out.String())
		}
		if _, err := os.Lstat(env.Paths.Opt); err == nil || len(comp.calls) != 0 {
			t.Errorf("%s: the host was touched (%v)", c.name, comp.calls)
		}
	}
}

// --profile that this server's compose.env does not hold is refused, not dropped. Mutation: the flag accepted and ignored; the same
// profile as the kept one refused, so that the first command line can not be repeated.
func TestInstallRefusesAProfileItWouldNotApply(t *testing.T) {
	k := newInstallKit(t)
	arch := k.panelArchive(t, releaseFiles("26.12.0"))
	for _, c := range []struct {
		name, envFile, profile string
		code                   int
	}{
		{"no compose.env", "", "mini", InstallOK},
		{"the kept one again", "CTRLZ_PROFILE=small\n", "small", InstallOK},
		{"no flag", "CTRLZ_PROFILE=small\n", "", InstallOK},
		{"another one", "CTRLZ_PROFILE=small\n", "mini", hostcheck.CodeProfileKept},
		{"a compose.env that names none", "A=1\n", "mini", hostcheck.CodeProfileKept},
	} {
		env, out, _ := k.env(t, goodFacts())
		if c.envFile != "" {
			writeAt(t, env.Paths.Etc+"/compose.env", c.envFile)
		}
		cfg := InstallConfig{Archive: arch, RootFile: k.rootPath, RootHash: k.rootHash, Profile: c.profile, CheckOnly: true}
		if code := Install(context.Background(), cfg, env); code != c.code {
			t.Errorf("%s: exit %d, want %d; output: %s", c.name, code, c.code, out.String())
		}
	}
}

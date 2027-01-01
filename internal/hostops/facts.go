package hostops

import (
	"bufio"
	"context"
	"errors"
	"net/netip"
	"os"
	"runtime"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// ComposeSubnets are the fixed subnets of the Compose networks (docker-compose.yml). A test holds this list to the file, so a new
// subnet of Compose cannot be left out of the install refusal.
func ComposeSubnets() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range []string{"10.213.77.0/24", "10.213.78.0/24", "fd00:213:77:1::/64", "fd00:213:77:2::/64"} {
		out = append(out, netip.MustParsePrefix(s))
	}
	return out
}

// DaemonJSON is the /etc/docker/daemon.json the installer writes (9.3 step 3): `live-restore` keeps containers up over a restart of
// the daemon only while ctrlz-panel.service is not stopped with it, and the unit requires docker.service, so a Docker update stops the
// panel all the same (osupgrade_stack.go, p6-ops 7.3). The json-file driver is capped so a container's log cannot fill the disk.
func DaemonJSON() []byte {
	return []byte("{\n  \"live-restore\": true,\n  \"log-driver\": \"json-file\",\n  \"log-opts\": {\n    \"max-size\": \"10m\",\n    \"max-file\": \"3\"\n  }\n}\n")
}

// ParseListening returns the local ports in the LISTEN state (TCP, state 0A) or bound (UDP, any state of a socket that is not
// connected) from the text of /proc/net/tcp, tcp6, udp or udp6.
func ParseListening(text string, tcp bool) []int {
	var out []int
	sc := bufio.NewScanner(strings.NewReader(text))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	first := true
	for sc.Scan() {
		if first {
			first = false
			continue
		}
		f := strings.Fields(sc.Text())
		if len(f) < 4 {
			continue
		}
		if tcp && f[3] != "0A" {
			continue
		}
		if !tcp && f[3] != "07" {
			continue
		}
		_, port, ok := strings.Cut(f[1], ":")
		if !ok {
			continue
		}
		n, err := strconv.ParseUint(port, 16, 16)
		if err != nil || n == 0 {
			continue
		}
		out = append(out, int(n))
	}
	return out
}

// ParseMemTotalKiB reads MemTotal of /proc/meminfo.
func ParseMemTotalKiB(text string) int64 {
	for _, l := range strings.Split(text, "\n") {
		if rest, ok := strings.CutPrefix(l, "MemTotal:"); ok {
			f := strings.Fields(rest)
			if len(f) >= 1 {
				n, err := strconv.ParseInt(f[0], 10, 64)
				if err == nil {
					return n
				}
			}
		}
	}
	return 0
}

// InstalledPackages returns the names among want that `dpkg-query -W -f '${Package} ${Status}\n'` lists as installed.
func InstalledPackages(out string, want []string) []string {
	var found []string
	set := map[string]bool{}
	for _, w := range want {
		set[w] = true
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 4 && set[f[0]] && f[len(f)-1] == "installed" && f[1] == "install" {
			found = append(found, f[0])
		}
	}
	return found
}

// UsedSubnets returns the subnets of ComposeSubnets that a route of the host overlaps (`ip -j route show`, both families).
func UsedSubnets(routes ...[]NetRoute) []string {
	var out []string
	for _, c := range ComposeSubnets() {
		for _, rs := range routes {
			hit := false
			for _, r := range rs {
				if !r.Default && r.Prefix.IsValid() && r.Prefix.Overlaps(c) && r.Dev != "" && !isDockerIface(r.Dev) {
					hit = true
				}
			}
			if hit {
				out = append(out, c.String())
				break
			}
		}
	}
	return out
}

// ReadInstallFacts reads what the refusals after the four need from this host. RootHashMismatch, GrantMissing and ArchiveError
// are the caller's: they come from the root file and the archive, which this function does not open.
func ReadInstallFacts(ctx context.Context, run Runner, root string) (hostcheck.InstallFacts, error) {
	f := hostcheck.InstallFacts{Basic: hostcheck.Local(), NCPU: runtime.NumCPU()}
	read := func(p string) string {
		b, _ := os.ReadFile(root + p)
		return string(b)
	}
	f.MemKiB = ParseMemTotalKiB(read("/proc/meminfo"))
	for _, p := range []string{"/proc/net/tcp", "/proc/net/tcp6"} {
		f.TCPInUse = append(f.TCPInUse, ParseListening(read(p), true)...)
	}
	for _, p := range []string{"/proc/net/udp", "/proc/net/udp6"} {
		f.UDPInUse = append(f.UDPInUse, ParseListening(read(p), false)...)
	}
	if st, err := os.Lstat(root + "/opt/ctrlz/current"); err == nil && st != nil {
		f.OwnInstalled = true
	}
	gib, err := freeDiskGiB(root + "/")
	if err != nil {
		return f, errors.New("the free disk space was not read")
	}
	f.FreeDiskGiB = gib
	if out, err := run.Run(ctx, "dpkg-query", "-W", "-f", "${Package} ${Status}\n"); err == nil {
		f.EnginePackages = InstalledPackages(string(out), hostcheck.ForeignEngines())
	}
	if b, err := os.ReadFile(root + "/etc/docker/daemon.json"); err == nil {
		f.DaemonJSONForeign = string(b) != string(DaemonJSON())
	} else if !errors.Is(err, os.ErrNotExist) {
		f.DaemonJSONForeign = true
	}
	var v4, v6 []NetRoute
	if b, err := run.Run(ctx, "ip", "-j", "-4", "route", "show"); err == nil {
		v4, _ = ParseIPRoute(b, false)
	}
	if b, err := run.Run(ctx, "ip", "-j", "-6", "route", "show"); err == nil {
		v6, _ = ParseIPRoute(b, true)
	}
	f.SubnetsInUse = UsedSubnets(v4, v6)
	ssh, err := ReadSSHPorts(ctx, run)
	if err != nil {
		f.SSHUnread = true // not a refusal: a healthy server is not stopped for a configuration that did not read
	}
	f.SSHPorts, f.SSHSource = ssh.Ports, ssh.Source
	f.SSHConfigPorts, f.SSHConfigUnread = ssh.ConfigPorts, ssh.ConfigUnread
	return f, nil
}

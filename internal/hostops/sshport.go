package hostops

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// The sources ReadSSHPorts names.
const (
	SSHFromSocket = "ssh.socket"
	SSHFromConfig = "sshd -T"
)

// SSHPortsRead is what ReadSSHPorts found.
type SSHPortsRead struct {
	// Ports are the TCP ports on which other hosts reach sshd now, sorted, and Source what they were read from.
	Ports  []int
	Source string
	// ConfigPorts are the ports sshd's configuration names where ssh.socket holds the sockets. Ubuntu generates the socket's addresses from
	// that configuration at a daemon-reload, and step 4 of the install makes one, so they are what listens from the next restart of the
	// socket or the next boot. ConfigUnread says `sshd -T` did not answer there, and the socket's answer stands alone.
	ConfigPorts  []int
	ConfigUnread bool
}

// ReadSSHPorts returns the ports on which other hosts reach sshd. The panel's firewall opens 22 alone, so this is asked before the table is
// loaded.
//
// Where systemd holds the sockets (Ubuntu 24.04 starts sshd by ssh.socket), the socket's addresses are what listens now, whatever
// sshd_config says, and the configuration is read too for what will listen later. Elsewhere it is sshd's effective configuration, includes
// and defaults applied, which `sshd -T` prints. A port on a loopback address alone is no way in from outside and is left out. It only reads.
func ReadSSHPorts(ctx context.Context, run Runner) (SSHPortsRead, error) {
	if _, err := run.Run(ctx, "systemctl", "is-active", "--quiet", "ssh.socket"); err == nil {
		if out, err := run.Run(ctx, "systemctl", "show", "ssh.socket", "--property=Listen"); err == nil {
			if ports, seen := ParseSocketListen(string(out)); seen {
				r := SSHPortsRead{Ports: ports, Source: SSHFromSocket}
				config, err := configuredSSHPorts(ctx, run)
				r.ConfigPorts, r.ConfigUnread = config, err != nil
				return r, nil
			}
		}
	}
	ports, err := configuredSSHPorts(ctx, run)
	if err != nil {
		return SSHPortsRead{}, err
	}
	return SSHPortsRead{Ports: ports, Source: SSHFromConfig}, nil
}

// configuredSSHPorts is what `sshd -T` names.
func configuredSSHPorts(ctx context.Context, run Runner) ([]int, error) {
	out, err := run.Run(ctx, "sshd", "-T")
	if err != nil {
		return nil, err
	}
	ports, seen := ParseSSHDPorts(string(out))
	if !seen {
		return nil, errors.New("sshd -T named no port")
	}
	return ports, nil
}

// ParseSocketListen reads the `Listen=ADDRESS (Stream)` lines of `systemctl show UNIT --property=Listen`. seen says a TCP address was
// among them; ports are those of an address that is not loopback.
func ParseSocketListen(text string) (ports []int, seen bool) {
	for _, line := range strings.Split(text, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Listen=")
		if !ok {
			continue
		}
		addr, kind, _ := strings.Cut(rest, " ")
		ap, err := netip.ParseAddrPort(addr)
		if kind != "(Stream)" || err != nil {
			continue // a unix or vsock socket
		}
		seen = true
		ports = addOutsidePort(ports, ap)
	}
	return ports, seen
}

// ParseSSHDPorts reads the output of `sshd -T`. Each `listenaddress` line is one socket sshd opens, port included; the `port` lines are
// read only when there is none.
func ParseSSHDPorts(text string) (ports []int, seen bool) {
	var fallback []int
	listens := false
	for _, line := range strings.Split(text, "\n") {
		f := strings.Fields(strings.ToLower(line))
		if len(f) < 2 {
			continue
		}
		switch f[0] {
		case "listenaddress":
			ap, err := netip.ParseAddrPort(f[1])
			if err != nil {
				continue
			}
			listens = true
			ports = addOutsidePort(ports, ap)
		case "port":
			if n, err := strconv.ParseUint(f[1], 10, 16); err == nil && n > 0 {
				fallback = append(fallback, int(n))
			}
		}
	}
	if listens {
		return ports, true
	}
	slices.Sort(fallback)
	return slices.Compact(fallback), len(fallback) > 0
}

func addOutsidePort(ports []int, ap netip.AddrPort) []int {
	if ap.Addr().Unmap().IsLoopback() || ap.Port() == 0 {
		return ports
	}
	if i, found := slices.BinarySearch(ports, int(ap.Port())); !found {
		ports = slices.Insert(ports, i, int(ap.Port()))
	}
	return ports
}

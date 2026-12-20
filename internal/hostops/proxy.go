package hostops

import (
	"errors"
	"net/netip"
	"strings"
)

// ParseProxy reads the one line of egress_proxy (p6-ops 3.3): `http://` or `socks5://`, optional credentials, an IP address and a
// port. An empty line is no proxy. The error is a fixed text: the line may carry credentials, so no part of it is ever quoted.
func ParseProxy(line string) (netip.AddrPort, error) {
	line = strings.TrimSpace(line)
	if line == "" {
		return netip.AddrPort{}, nil
	}
	bad := errors.New("egress_proxy: not an address and port")
	rest := ""
	switch {
	case strings.HasPrefix(line, "http://"):
		rest = line[len("http://"):]
	case strings.HasPrefix(line, "socks5://"):
		rest = line[len("socks5://"):]
	default:
		return netip.AddrPort{}, bad
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	rest = strings.TrimSuffix(rest, "/")
	ap, err := netip.ParseAddrPort(rest)
	if err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" || ap.Addr().IsUnspecified() || ap.Addr().IsMulticast() {
		return netip.AddrPort{}, bad
	}
	return ap, nil
}

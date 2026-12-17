package fetch

import (
	"net"
	"net/netip"
	"net/url"
	"strconv"
)

// proxy is a parsed `egress_proxy` line. The value may hold credentials, so the type has no
// String method and nothing here formats it.
type proxy struct {
	u *url.URL
	// addr is "ip:port", the one address the client may dial when a proxy is set.
	addr string
}

// parseProxy reads the `egress_proxy` setting (p6-ops 3.3): one line, `http://` or `socks5://`
// with optional credentials, an IP address and a port. An empty line is no proxy. The error
// carries nothing of the line.
//
// The host must be an IP address so that no name is resolved to find the proxy: names are
// resolved by the proxy (6.5), and a proxy that is found by a name would be the one place the
// panel resolves a name itself with the firewall holding only its address open (9.5).
func parseProxy(line string) (*proxy, error) {
	if line == "" {
		return nil, nil
	}
	u, err := url.Parse(line)
	if err != nil {
		return nil, errConfig
	}
	if u.Scheme != "http" && u.Scheme != "socks5" {
		return nil, errConfig
	}
	if u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return nil, errConfig
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		return nil, errConfig
	}
	if ip.Zone() != "" {
		return nil, errConfig
	}
	if port, err := strconv.ParseUint(u.Port(), 10, 16); err != nil || port == 0 {
		return nil, errConfig
	}
	// The transport dials the host and port the URL names, spelled as net.JoinHostPort spells them
	// (brackets for IPv6), so the dial guard compares with that same text and not with a form of its
	// own.
	u.Path = ""
	return &proxy{u: u, addr: net.JoinHostPort(u.Hostname(), u.Port())}, nil
}

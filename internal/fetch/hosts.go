package fetch

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// classSpec is what a class fixes at compile time (p6-ops 6.5). It is a function over literals
// and not a package variable, because the module forbids package-level mutable state and a list
// that can be appended to is not a closed list.
type classSpec struct {
	// hosts is the compiled-in part of the class's list.
	hosts []string
	// extra says Config.Hosts may add to the list: CAT's registry hosts, the mirror's host.
	extra bool
	// total is the whole time of one fetch.
	total time.Duration
	// dateRule says the class is a data class: a Date header within MaxClockSkew of the panel's
	// clock is required, so a panel with a wrong clock publishes nothing.
	dateRule bool
}

func specOf(c Class) (classSpec, bool) {
	switch c {
	case ClassACME:
		return classSpec{
			hosts: []string{
				"acme-v02.api.letsencrypt.org",
				"acme-staging-v02.api.letsencrypt.org",
				"acme.zerossl.com",
				"ari.trust-provider.com",
			},
			total: ACMETotalTime,
		}, true
	case ClassCatalog:
		return classSpec{extra: true, total: TotalTime, dateRule: true}, true
	case ClassRoot:
		return classSpec{hosts: []string{"www.internic.net"}, total: TotalTime, dateRule: true}, true
	case ClassRelease:
		return classSpec{hosts: []string{"api.github.com"}, extra: true, total: TotalTime}, true
	}
	return classSpec{}, false
}

// errConfig is the one error of a bad Config or mirror setting. It says what kind of value was
// wrong and never repeats it: a proxy line can hold a password.
var errConfig = errors.New("fetch: invalid configuration")

// normHost returns the form of a host name that the list compares: lower case, no trailing dot.
// It refuses what is not a plain DNS name, so an IP address (which the address rule judges at
// dial time, but which no class lists) and a name with a port, a path or a space never match.
func normHost(h string) (string, bool) {
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" || len(h) > 253 {
		return "", false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return "", false
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '-', c == '.':
		default:
			return "", false
		}
	}
	if strings.HasPrefix(h, ".") || strings.Contains(h, "..") || strings.HasPrefix(h, "-") {
		return "", false
	}
	return h, true
}

// MirrorHost returns the host of the release mirror's base URL (CTRLZ_RELEASE_MIRROR), for
// Config.Hosts of ClassRelease. An empty base means no mirror and gives "". The base must be
// https on 443 with a plain DNS name and no user information, so the setting cannot widen the
// list beyond one named host.
func MirrorHost(base string) (string, error) {
	if base == "" {
		return "", nil
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.User != nil || (u.Port() != "" && u.Port() != "443") {
		return "", errConfig
	}
	h, ok := normHost(u.Hostname())
	if !ok {
		return "", errConfig
	}
	return h, nil
}

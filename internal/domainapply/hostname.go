package domainapply

import (
	"strings"
)

// validHost is the hostname grammar of domain_settings' CHECK constraints (p4-nodes 3.2 item 6): lower-case labels of
// [a-z0-9-], 1 to 63 characters, never starting or ending with a hyphen, at most 253 characters in all. It is asked
// again here, whatever the database said, because these values end up in a file Compose reads, in a Caddyfile and in a
// file name: the one place the apply step may not trust a row is where the row becomes text for another program.
func validHost(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// validZone is a DNS zone of the service: a hostname that starts with "dns." and has more after it (the CHECK's LIKE
// 'dns.%').
func validZone(z string) bool {
	return strings.HasPrefix(z, "dns.") && validHost(z)
}

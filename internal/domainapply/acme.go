package domainapply

import (
	"os"
	"path/filepath"
	"regexp"
)

// The host script deploy/host/ctrlz-acme-renew installs a Let's Encrypt pair for the three public hosts and points each
// host's snippet at it with exactly one line. A host with no uploaded certificate is not a host with no certificate when its
// snippet is that line: removing it would drop the host to Caddy's private CA (local_certs), which browsers refuse, and the
// next prune would delete the pair. So an ACME snippet is the host's install and is left alone; an uploaded certificate that
// the rule accepts still replaces it, as it replaces any snippet.
var acmeSnippetRe = regexp.MustCompile(`^tls ` + regexp.QuoteMeta(caddyTLSDir) +
	`/(ctrlz-web-[0-9]{14})\.crt ` + regexp.QuoteMeta(caddyTLSDir) + `/(ctrlz-web-[0-9]{14})\.key\n?$`)

// acmeInstalled says whether the snippet of the host is the ACME script's and its pair is on disk. A snippet that names two
// different stamps, has other lines, or whose pair is gone is not: Caddy would not load it, so it is treated as any other
// stale snippet.
func acmeInstalled(dir, host string) bool {
	b, err := os.ReadFile(snippetPath(dir, host))
	if err != nil {
		return false
	}
	m := acmeSnippetRe.FindSubmatch(b)
	if m == nil || string(m[1]) != string(m[2]) {
		return false
	}
	for _, ext := range []string{".crt", ".key"} {
		fi, err := os.Lstat(filepath.Join(dir, string(m[1])+ext))
		if err != nil || !fi.Mode().IsRegular() {
			return false
		}
	}
	return true
}

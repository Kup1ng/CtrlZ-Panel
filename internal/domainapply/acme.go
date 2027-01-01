package domainapply

import (
	"errors"
	"fmt"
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
// stale snippet. A file that is missing, or is not a small regular file, is "no". A file that cannot be read or inspected is an error and never "no", as in
// keepNamed: the caller would otherwise remove the snippet that is being served because of a passing I/O fault.
func acmeInstalled(dir, host string) (bool, error) {
	b, st, err := readBounded(dir, snippetName(host), maxSnippet)
	if err != nil {
		return false, fmt.Errorf("read the snippet of the host %s: %w", host, err)
	}
	if st != fileRegular {
		return false, nil // missing, or not a file of ours (a link, a FIFO, a huge file): never the ACME script's
	}
	m := acmeSnippetRe.FindSubmatch(b)
	if m == nil || string(m[1]) != string(m[2]) {
		return false, nil
	}
	for _, ext := range []string{".crt", ".key"} {
		fi, err := os.Lstat(filepath.Join(dir, string(m[1])+ext))
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		if err != nil {
			return false, fmt.Errorf("inspect the Let's Encrypt pair of the host %s: %w", host, err)
		}
		if !fi.Mode().IsRegular() {
			return false, nil
		}
	}
	return true, nil
}

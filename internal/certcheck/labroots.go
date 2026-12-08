package certcheck

import (
	"crypto/x509"
	"os"
)

// addRootsFile adds every certificate of the PEM file to the pool; it is the whole of what a lab build does with the root of
// its test CA. A file that is missing or does not parse adds nothing: the lab then fails its own check, which is the right
// place for it. It lives outside the lab file so that a default build tests it (the root module has no test file that only the
// tag builds), and it is never called with a name from the environment there: only lab.go does that, and lab.go is built
// only with the tag.
func addRootsFile(p *x509.CertPool, path string) {
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	p.AppendCertsFromPEM(b)
}

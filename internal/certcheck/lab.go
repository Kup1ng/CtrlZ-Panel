//go:build ctrlz_lab

package certcheck

import (
	"crypto/x509"
	"os"
)

// labRootsEnv names a PEM file with the root of the lab's test CA (Pebble hands out a new root at each start, so the lab
// writes it to a file and names it here). This file is built only with the ctrlz_lab tag, so neither the variable nor the
// read is in a release binary.
const labRootsEnv = "CTRLZ_LAB_ROOTS_FILE"

// addLabRoots adds every certificate of that file to the pool. A file that is missing or does not parse adds nothing:
// the lab then fails its own check, which is the right place for it.
func addLabRoots(p *x509.CertPool) {
	path := os.Getenv(labRootsEnv)
	if path == "" {
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		return
	}
	p.AppendCertsFromPEM(b)
}

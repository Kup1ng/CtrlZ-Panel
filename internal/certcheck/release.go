//go:build !ctrlz_lab

package certcheck

import "crypto/x509"

// addLabRoots is where a lab build adds the root of its test CA. In a release binary it is nothing, and the name of the
// variable the lab file reads is not compiled in at all, so a release binary cannot be told to trust a private root
// (p6-ops 5.5: "to Pebble's root only in a build with the tag ctrlz_lab").
func addLabRoots(*x509.CertPool) {}

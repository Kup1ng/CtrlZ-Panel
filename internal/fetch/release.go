//go:build !ctrlz_lab

package fetch

import "crypto/x509"

// extraRules is what a lab build adds to every class. In a release binary it is nothing, and the
// lab file's host name, port and private range are not compiled in at all, which p6-ops 11.2 S1
// proves by looking for them in the built binary.
func extraRules() rules { return rules{} }

// labBuild lets one test file judge both builds without a build tag of its own, which no CI shard
// would compile.
const labBuild = false

// addLabRoots is where a lab build adds the roots of its test CA to the pool of trusted roots. Nothing in a release.
func addLabRoots(*x509.CertPool) {}

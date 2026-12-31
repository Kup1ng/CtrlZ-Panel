//go:build !ctrlz_lab

package source

import "errors"

// labBuild is false in every build that is not a lab build. lab.go holds the fixture registry; here there is none, and the host name and the
// licence text of the fixtures are not compiled in at all, which TestReleaseRegistryHasNoLabSource and the binary check of p6-ops 11.2 rely on.
const labBuild = false

// Lab answers that this build has no fixture registry. It exists so that code written for both builds compiles in both; nothing in a release
// build can reach the overlay.
func Lab() (*Registry, error) {
	if !labBuild {
		return nil, errors.New("source: this build has no fixture registry (it needs the ctrlz_lab tag)")
	}
	return nil, nil
}

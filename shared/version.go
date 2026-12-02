// Package ctrlzshared holds the version of the shared contract a binary was built with.
package ctrlzshared

import (
	_ "embed"
	"strings"
)

//go:embed VERSION
var version string

// ContractVersion is the version of the shared module in this build, read from the VERSION file the module
// carries. A node that was not stamped with a release version reports it, so a binary built from a tree with the
// D82 code says so even when nobody passed -ldflags: the free-DNS gate (wire.MinFreeIPNodeVersion) compares this
// string, and a build that cannot say what it contains must not be the reason free DNS can never be switched on
// (S-r1-2). A release stamps a higher number of its own with -X main.version.
func ContractVersion() string { return strings.TrimSpace(version) }

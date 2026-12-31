//go:build !linux

package restore

// untrustedOpenFlags has no effect off Linux: the host tool only runs on the server, and these builds exist so the package compiles.
const untrustedOpenFlags = 0

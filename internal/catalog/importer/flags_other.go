//go:build !unix

package importer

// openExtra is empty where the platform has no such flags (a developer's machine); the panel host is Linux.
const openExtra = 0

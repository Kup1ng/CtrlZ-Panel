// Package source is the registry of catalogue sources (p6-catalog.md 5.1): which lists the panel may read, from which
// hosts, under which licence, and how large each one may be. A source is code, not data an admin types in, because a source
// needs its licence read and its host put on the closed fetch list; the admin can only turn one off.
//
// The package reads one embedded file, sources.yaml, and refuses to start on a registry that breaks the rules of 5.1. That is
// the structural check K2 of 17.2 applied at load time, so no later package has to trust a half-valid entry.
package source

// The limits of p6-catalog.md 14. They are defined once here so the parsers, the checks and the importers read one number.
// Every value is provisional (D31) until the load run of 17.6 measures it.
const (
	// MaxLine is the longest line a parser reads. A longer one is counted as unparsable, never buffered.
	MaxLine = 1024
	// MaxBytesCeiling is the largest max_bytes a registry entry may ask for, decompressed.
	MaxBytesCeiling = 256 << 20
	// MaxBytesNRD is the ceiling of hagezi-nrd: 20,000,000 entries of 20 bytes.
	MaxBytesNRD = 384 << 20
	// MaxSourcesJSON bounds the manifest of a fetched directory (6.1).
	MaxSourcesJSON = 1 << 20
	// MaxRawBytes bounds all raw files on disk.
	MaxRawBytes = 4 << 30

	// MaxServices is the number of services.
	MaxServices = 5000
	// MaxServiceDomains is the number of effective domains of one service.
	MaxServiceDomains = 2000
	// MaxServiceDomainsTotal is the number of effective domains of all services.
	MaxServiceDomainsTotal = 100000
	// MaxNoRedirect, MaxProtected, MaxDenylist, MaxAliases, MaxSentinels and MaxRewrites bound the lists.
	MaxNoRedirect = 200000
	MaxProtected  = 20000
	MaxDenylist   = 5000
	MaxAliases    = 10000
	MaxSentinels  = 200
	MaxRewrites   = 2000
	// MaxNoRedirectLabels is the label count of a never-proxied row (9.1 item 2).
	MaxNoRedirectLabels = 8
)

// Package logos knows which logo slugs the panel's icon set has (p6-catalog 8.8), so that the admin's service routes can refuse a logo that no page
// could draw (`logo_unknown`). The list is a copy of packages/icons/logos/manifest.json made into one slug per line, because a Go binary cannot
// read the web package while it runs; TestSlugsMatchTheManifest holds the two together, so a logo added to the icon set fails the test until
// slugs.txt is made again.
package logos

import (
	"embed"
	"strings"
)

// slugsFS is a file system and not a string so that nothing can change the list while the program runs. The package keeps no other state: a
// lookup reads the 95 short lines again, which costs less than the admin's own request around it and keeps the package free of mutable globals.
//
//go:embed slugs.txt
var slugsFS embed.FS

func text() string {
	b, err := slugsFS.ReadFile("slugs.txt")
	if err != nil {
		// The file is part of the build: a read that fails is a broken binary and not a state to recover from.
		panic("logos: the embedded slug list is missing: " + err.Error())
	}
	return string(b)
}

// Known reports whether the icon set has a logo with this slug.
func Known(slug string) bool {
	if slug == "" || strings.ContainsAny(slug, "\r\n") {
		return false
	}
	return strings.Contains("\n"+text(), "\n"+slug+"\n")
}

// Slugs returns the slugs, for the drift test.
func Slugs() []string {
	var out []string
	for _, l := range strings.Split(text(), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

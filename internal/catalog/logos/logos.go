// Package logos knows which logo slugs the panel's icon set has (p6-catalog 8.8), so that the admin's service routes can refuse a logo that no page
// could draw (`logo_unknown`), and which icon the reviewed table gives each service, so that gate line S10 can check it and count the services that
// show a letter. A Go binary cannot read the web package while it runs, so both are copies that packages/icons/scripts/logos.mjs writes:
// slugs.txt from the icons in use and services_generated.go from packages/icons/logos/services.json. The tests here hold the copies to their sources.
package logos

import (
	"embed"
	"strings"
)

// listsFS is a file system and not a string so that nothing can change a list while the program runs. The package keeps no other state: a
// lookup reads the few hundred short lines again, which costs less than the admin's own request around it and keeps the package free of
// mutable globals.
//
//go:embed slugs.txt
var listsFS embed.FS

func text(name string) string {
	b, err := listsFS.ReadFile(name)
	if err != nil {
		// The file is part of the build: a read that fails is a broken binary and not a state to recover from.
		panic("logos: the embedded list " + name + " is missing: " + err.Error())
	}
	return string(b)
}

// Known reports whether the icon set has a logo with this slug.
func Known(slug string) bool {
	if slug == "" || strings.ContainsAny(slug, "\r\n") {
		return false
	}
	return strings.Contains("\n"+text("slugs.txt"), "\n"+slug+"\n")
}

// Slugs returns the slugs of the icon set.
func Slugs() []string {
	var out []string
	for _, l := range strings.Split(text("slugs.txt"), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// Services returns the reviewed table: service id to the icon that stands for it. A service that is not in it shows its first letter; nothing
// matches a service to an icon by name.
func Services() map[string]string {
	out := map[string]string{}
	for _, l := range strings.Split(serviceTable, "\n") {
		if service, icon, ok := strings.Cut(strings.TrimSpace(l), " "); ok {
			out[service] = icon
		}
	}
	return out
}

package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// The commands of the page "Make a release" that are this program's, as a person copies them, are read by it without a
// complaint about their form. They run in an empty folder, with nothing announced and no way to fetch, so each one stops at
// its first missing input. Mutations caught: a flag renamed, dropped or newly required while the page keeps the old command.
func TestTheReleasePageCommandsAreOnesTheBuilderTakes(t *testing.T) {
	content, err := filepath.Abs(filepath.Join("..", "..", "content"))
	if err != nil {
		t.Fatal(err)
	}
	d := deps{
		registry: func() (*source.Registry, error) { return unannouncedRegistry(t), nil },
		getter:   func(*source.Registry) (fetch.Getter, error) { return nil, errors.New("no network in a test") },
	}
	placeholder := regexp.MustCompile(`<[^<>]*>`)
	for _, lang := range []string{"en", "fa"} {
		b, err := os.ReadFile(filepath.Join(content, lang, "tech", "build-release.mdx"))
		if err != nil {
			t.Fatal(err)
		}
		t.Chdir(t.TempDir())
		ran := map[string]int{}
		for _, line := range strings.Split(string(b), "\n") {
			args, ok := strings.CutPrefix(strings.TrimRight(line, "\r"), "./ctrlz-release ")
			if !ok {
				continue
			}
			// A number, since some placeholders are versions.
			words := strings.Fields(placeholder.ReplaceAllString(args, "1"))
			ran[words[0]]++
			var out, errw bytes.Buffer
			if code := runWith(words, &out, &errw, time.Unix(1_800_000_000, 0), d); code == 2 || strings.Contains(errw.String(), "usage:") {
				t.Errorf("%s: %q: exit %d, %q", lang, line, code, errw.String())
			}
		}
		// A page that lost its commands, or one the pattern no longer reads, would pass with nothing run.
		if ran["fetch"] != 1 || ran["build"] != 7 || ran["catalog"] != 5 || ran["pack"] != 8 {
			t.Errorf("%s: the page runs %v, want 1 fetch, 7 build, 5 catalog and 8 pack", lang, ran)
		}
	}
}

// A build whose min_version is its own version closes every way back: `ctrlz upgrade` asks to go on with none, and a node
// refuses its own rollback and stays on a broken build. So the commands of the page give the version in use, which only the
// owner knows, as a placeholder. Mutations caught: the panel command without --min-version or --highest; a bundle command
// that passes the new version ($V) as the floor, or no floor; a data kind that rolls back built without one.
func TestTheReleasePageKeepsAWayBack(t *testing.T) {
	floor := regexp.MustCompile(` --min-version <[^<>]+>( |$)`)
	highest := regexp.MustCompile(` --highest <[^<>]+>( |$)`)
	for _, lang := range []string{"en", "fa"} {
		b, err := os.ReadFile(filepath.Join("..", "..", "content", lang, "tech", "build-release.mdx"))
		if err != nil {
			t.Fatal(err)
		}
		found := 0
		for _, line := range strings.Split(string(b), "\n") {
			line = strings.TrimRight(line, "\r")
			panel := strings.HasPrefix(line, "./ctrlz-release build panel ")
			// `rollback` of the admin serves the data kinds filters and services; the panel signs its own copy of geoip.
			data := strings.HasPrefix(line, "./ctrlz-release build dir --kind filters ") || strings.HasPrefix(line, "./ctrlz-release build dir --kind services ")
			node := strings.HasPrefix(line, "./ctrlz-bundle build")
			if !panel && !data && !node {
				continue
			}
			found++
			if !floor.MatchString(line) {
				t.Errorf("%s: no version in use as --min-version: %s", lang, line)
			}
			if panel && !highest.MatchString(line) {
				t.Errorf("%s: the panel build has no --highest: %s", lang, line)
			}
		}
		if found != 6 {
			t.Errorf("%s: the page has %d builds with a floor, want the panel, node, Xray, filters and both ways to build services", lang, found)
		}
	}
}

package rules_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/fetcher"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/rules"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Each list has a sentence in every language for each of its codes, and no sentence for a word the worker cannot write. It fails when a code is added
// to a list without a text, when a text is left for a code that was dropped, and when a language lags behind.
func TestTheConsoleHasAWordForEveryCatalogueCode(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		raw, err := os.ReadFile(filepath.Join("..", "..", "..", "packages", "i18n", "messages", lang, "catalog.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			RequestErrors map[string]string `json:"requestErrors"`
			BuildErrors   map[string]string `json:"buildErrors"`
			Sources       struct {
				Errors map[string]string `json:"errors"`
			} `json:"sources"`
		}
		if err := json.Unmarshal(raw, &doc); err != nil {
			t.Fatalf("%s: %v", lang, err)
		}
		for _, c := range []struct {
			name  string
			texts map[string]string
			codes []string
		}{
			{"requestErrors", doc.RequestErrors, rules.RequestCodes()},
			{"buildErrors", doc.BuildErrors, rules.BuildCodes()},
			{"sources.errors", doc.Sources.Errors, rules.SourceCodes()},
		} {
			var have []string
			for k, v := range c.texts {
				if v == "" {
					t.Errorf("%s %s.%s is empty", lang, c.name, k)
				}
				have = append(have, k)
			}
			want := append(c.codes, "unknown") // what the page says for a row written by a newer worker
			slices.Sort(have)
			slices.Sort(want)
			if !slices.Equal(have, want) {
				t.Errorf("%s %s\n has  %v\n want %v", lang, c.name, have, want)
			}
		}
	}
}

// What a fetch can report ends up in catalog_sources.last_error. It fails when the fetcher learns a failure the list does not have.
func TestEveryFetchFailureIsASourceCode(t *testing.T) {
	for _, r := range []fetcher.Result{fetcher.ResultUnreachable, fetcher.ResultRefused, fetcher.ResultTooLarge, fetcher.ResultBadFile,
		fetcher.ResultNoSpace, fetcher.ResultClockWrong} {
		code, ok := r.Code()
		if !ok || !slices.Contains(rules.SourceCodes(), string(code)) {
			t.Errorf("result %q: code %q is not in the list", r, code)
		}
	}
}

// Every way a version becomes `failed` reads as its own code of the list. It fails when the route goes back to one word for all of them, and when a
// word of a report that has no text is passed through to the page.
func TestBuildCodeNamesWhyTheVersionFailed(t *testing.T) {
	at := time.Unix(1_800_000_000, 0)
	for _, c := range []struct {
		report   string
		released *time.Time
		want     string
	}{
		{`{"crashed": true, "crashes": 1}`, nil, rules.BuildCrashed},
		{`{"error": "build_error"}`, nil, rules.BuildError},
		{`{"error": "build_timeout"}`, nil, rules.BuildTimeout},
		{`{"error": "something new"}`, nil, rules.BuildError},
		{`{"lines": []}`, nil, rules.BuildGateRefused},
		{``, nil, rules.BuildGateRefused},
		{`{"lines": []}`, &at, rules.BuildNodeRefused},
	} {
		got := rules.BuildCode(store.CatalogVersion{State: "failed", Report: []byte(c.report), ReleasedAt: c.released})
		if got != c.want || !slices.Contains(rules.BuildCodes(), got) {
			t.Errorf("report %q released %v: %q, want %q", c.report, c.released != nil, got, c.want)
		}
	}
}

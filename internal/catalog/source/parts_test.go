package source

import (
	"maps"
	"strings"
	"testing"
)

// The shipped entries: phishing-database is the split list of its project's folder, on the host it was read from before, and the
// three OISD hosts are one provider.
//
// Mutations: the old address; a part asked for on another host; an OISD source that lost its provider.
func TestTheShippedSplitListAndProvider(t *testing.T) {
	r := mustLoad(t)
	s, ok := r.Get("phishing-database")
	if !ok || s.MaxParts < 3 {
		t.Fatalf("phishing-database is not a split list with room for a third part: %+v", s)
	}
	const dir = "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-domains-ACTIVE/"
	if s.URLs[0] != dir+"phishing-domains-ACTIVE.manifest.txt" || s.PartURL(2) != dir+"phishing-domains-ACTIVE2.txt" {
		t.Errorf("manifest %s, second part %s", s.URLs[0], s.PartURL(2))
	}
	want := map[string]string{"nsfw.oisd.nl": "oisd", "small.oisd.nl": "oisd", "big.oisd.nl": "oisd"}
	if got := r.Providers(); !maps.Equal(got, want) {
		t.Errorf("providers %v, want %v", got, want)
	}
}

// What max_parts and provider may say.
func TestSplitListAndProviderRules(t *testing.T) {
	entry := func(id, u, extra string) string {
		return "  - id: " + id + "\n    class: filters\n    urls: [" + u + "]\n    licence: MIT\n    licence_url: https://l.example.org/L\n" +
			"    notice: n\n    expect: {min: 1, max: 9}\n    max_bytes: 100\n    match: suffix\n" + extra
	}
	parse := func(entries ...string) error {
		_, err := Parse([]byte("version: 1\nsources:\n" + strings.Join(entries, "") + "modes: {}\n"))
		return err
	}
	const man, plain = "https://a.example.org/x.manifest.txt", "    format: domains\n"
	if err := parse(entry("a", man, plain+"    max_parts: 2\n"), entry("b", "https://b.example.org/y", plain+"    provider: p\n")); err != nil {
		t.Fatalf("a good registry: %v", err)
	}
	for name, entries := range map[string][]string{
		"too many parts":         {entry("a", man, plain+"    max_parts: 17\n")},
		"a negative bound":       {entry("a", man, plain+"    max_parts: -1\n")},
		"not a manifest":         {entry("a", "https://a.example.org/x.txt", plain+"    max_parts: 2\n")},
		"no stem":                {entry("a", "https://a.example.org/.manifest.txt", plain+"    max_parts: 2\n")},
		"a format with a header": {entry("a", man, "    format: adblock-dns\n    max_parts: 2\n")},
		"a required header":      {entry("a", man, plain+"    max_parts: 2\n    header: {required: [Title]}\n")},
		"a checksum":             {entry("a", man, plain+"    max_parts: 2\n    checksum_url: https://a.example.org/s\n")},
		"a provider with a dot":  {entry("a", man, plain+"    provider: a.example.org\n")},
		"a host of two providers": {entry("a", "https://h.example.org/a", plain+"    provider: p\n"),
			entry("b", "https://h.example.org/b", plain)},
	} {
		if parse(entries...) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

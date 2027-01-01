package realrun

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"unicode"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// textPrefix starts every printed line of a licence text. It keeps a line of an upstream file from being read as anything of this
// report or as a command of the CI runner.
const textPrefix = "r1 text| "

// licenceAnswer is what one licence URL gave; many sources of one project share a URL, and it is asked once.
type licenceAnswer struct {
	text   []byte
	code   string
	status int
}

// Licences is the first mode: it fetches only the licence texts of the approved sources and prints each text once, and for each
// source the hash to pin. No list is fetched. It answers how many sources have no text that can be pinned as it is: none came, or
// it does not look like the declared licence. One that fails does not hide the others.
func Licences(ctx context.Context, c Config) (int, error) {
	if err := c.check(); err != nil {
		return 0, err
	}
	seen := map[string]licenceAnswer{}
	failed, total := 0, 0
	for _, s := range c.approved() {
		if err := ctx.Err(); err != nil {
			return failed, err
		}
		a, ok := seen[s.LicenceURL]
		if !ok {
			a = getLicence(ctx, c.Getter, s.LicenceURL)
			seen[s.LicenceURL] = a
		}
		total++
		if a.code != "" {
			failed++
			c.line("licence", "id", s.ID, "result", a.code, "status", a.status, "url", s.LicenceURL)
			continue
		}
		if !c.printLicence(s, a.text) {
			failed++
		}
	}
	c.line("summary", "mode", "licences", "sources", total, "failed", failed)
	return failed, nil
}

// printLicence prints what a person needs to judge a text, and the line `r1-pin` reads. It answers whether the text looks like the
// declared licence; when it does not, the line has the other word and the hash is not pinned unless a person accepts it.
func (c *Config) printLicence(s source.Source, text []byte) bool {
	sum := sha256.Sum256(text)
	hash := hex.EncodeToString(sum[:])
	looks := licenceFamily(text)
	// The URL is a constant of the registry, so it may stand in the report.
	c.line("licence", "id", s.ID, "result", "ok", "bytes", len(text), "declared", s.Licence, "looks", looks, "as_declared", looks == s.Licence, "url", s.LicenceURL, "sha256", hash)
	c.printText(hash, text)
	word := pinWord
	if looks != s.Licence {
		word = unpinnableWord
	}
	c.write(word + " id=" + s.ID + " licence_sha256=" + hash)
	return looks == s.Licence
}

// printText puts a licence text into the log, once, so that a person reads what they pin. It is a public legal text of at most
// parse.MaxLicenceText and no byte of a list.
func (c *Config) printText(hash string, text []byte) {
	if c.printed[hash] {
		return
	}
	c.printed[hash] = true
	c.line("licence-text", "sha256", hash, "bytes", len(text))
	for _, l := range strings.Split(strings.TrimRight(string(text), "\r\n"), "\n") {
		c.write(textPrefix + inert(strings.TrimSuffix(l, "\r")))
	}
	c.line("licence-text-end", "sha256", hash)
}

// inert takes out of a line of an upstream text what a log reader acts on: control characters and line separators, the format
// characters that show a reader another order or other words than the bytes that are hashed (bidirectional marks), the two forms
// of a GitHub workflow command, and the words `r1-pin` reads.
func inert(l string) string {
	l = strings.Map(func(r rune) rune {
		if r != '\t' && (unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029') {
			return ' '
		}
		return r
	}, l)
	// The runner takes `##[` anywhere in a line, and `::` at its start; a replacement can make a new pair, so it repeats.
	l = strings.ReplaceAll(l, "##[", "# #[")
	for strings.Contains(l, "::") {
		l = strings.ReplaceAll(l, "::", ": :")
	}
	return strings.ReplaceAll(l, "r1-", "r1_")
}

// titleBytes is how far into a text the title or first sentence of a licence is looked for. A licence names other licences in its
// body (MPL-2.0 names the GPL and the AGPL with their versions), so a word anywhere in a text says nothing about which one it is.
const titleBytes = 600

// licenceFamily names the licence a text looks like. A text that is not the declared licence is not pinned without a person's
// word; this is a match on titles and last sentences, not a proof, and the text itself is printed for the reader. A rider is most
// often added under a long text, where no title says anything about it and a reader is not likely to look, so a text that does not
// end as its licence ends is `unknown`, whatever the rider says.
func licenceFamily(text []byte) string {
	// Invisible format characters would split a word of a rider for this match and not for a reader.
	visible := strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, string(text))
	t := strings.ToLower(strings.Join(strings.Fields(visible), " "))
	family := familyByWords(t)
	ends := lastWords(family)
	if len(ends) > 0 && !slices.ContainsFunc(ends, func(e string) bool { return strings.HasSuffix(t, e) }) {
		return "unknown"
	}
	return family
}

// familyByWords reads a normalised text (lower case, single spaces) by its title, its grant and the wordings that restrict use.
func familyByWords(t string) string {
	if strings.Contains(t, "<html") || strings.Contains(t, "<!doctype") {
		return "html_page"
	}
	head := t[:min(len(t), titleBytes)]
	titled := func(s string) bool { return strings.Contains(head, s) }
	// The sentence of the Unlicense that names both uses is no restriction.
	open := strings.ReplaceAll(t, "commercial or non-commercial", "")
	says := func(s string) bool { return strings.Contains(open, s) }
	// A rider takes commercial use out of any licence, long or short. No long licence the registry declares has one of these
	// wordings: the GPL's "occasionally and noncommercially" and CC0's "without limitation commercial purposes" are not among them.
	rider := slices.ContainsFunc([]string{"commons clause", "not for commercial", "for commercial purposes", "non-commercial use",
		"noncommercial use", "commercial use is"}, says)
	switch {
	case rider, titled("attribution-noncommercial"):
		return "noncommercial"
	case titled("mozilla public license version 2.0"), titled("mozilla public license, version 2.0"):
		return "MPL-2.0"
	case titled("gnu general public license version 3, 29 june 2007"):
		return "GPL-3.0"
	case titled("attribution-sharealike 4.0 international"):
		return "CC-BY-SA-4.0"
	case titled("attribution 4.0 international"):
		return "CC-BY-4.0"
	case titled("cc0 1.0 universal"):
		return "CC0-1.0"
	// A short licence says none of these bare words itself (the sentence of the Unlicense is out already), so any of them restricts it.
	case slices.ContainsFunc([]string{"noncommercial", "non-commercial", "non commercial"}, says):
		return "noncommercial"
	case strings.Contains(t, "permission is hereby granted, free of charge"):
		return "MIT"
	case titled("free and unencumbered software released into the public domain"):
		return "Unlicense"
	}
	return "unknown"
}

// lastWords are the endings the published text of a licence has, lower case; nil for a word that names no licence.
func lastWords(family string) []string {
	switch family {
	case "MPL-2.0":
		return []string{"as defined by the mozilla public license, v. 2.0."}
	case "GPL-3.0":
		// The text is published with and without the appendix on how to apply it.
		return []string{"why-not-lgpl.html>.", "end of terms and conditions"}
	case "CC-BY-4.0", "CC-BY-SA-4.0":
		return []string{"creative commons may be contacted at creativecommons.org."}
	case "CC0-1.0":
		return []string{"with respect to this cc0 or use of the work."}
	case "MIT":
		return []string{"other dealings in the software."}
	case "Unlicense":
		return []string{"unlicense.org>", "unlicense.org/>"}
	}
	return nil
}

// getLicence asks one licence URL the way the fetch function does (the same cap and the same check of the text).
func getLicence(ctx context.Context, g fetch.Getter, url string) licenceAnswer {
	var buf bytes.Buffer
	if _, err := g.Get(ctx, fetch.Request{URL: url, MaxBytes: parse.MaxLicenceText}, &buf); err != nil {
		a := licenceAnswer{code: "unreachable"}
		if code, ok := fetch.CodeOf(err); ok {
			a.code = string(code)
			var fe *fetch.Error
			if errors.As(err, &fe) {
				a.status = fe.Status
			}
		}
		return a
	}
	if buf.Len() == 0 || parse.CheckLicenceText(buf.Bytes()) != nil {
		return licenceAnswer{code: "bad_file"}
	}
	return licenceAnswer{text: buf.Bytes()}
}

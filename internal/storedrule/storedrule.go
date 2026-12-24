// Package storedrule reads the rule_key of a saved rule. It is one reader for everything that takes a key back out of the
// database (the compiler, and the save path's checks of names that are never proxied), so that the two cannot disagree about
// what a saved rule means.
package storedrule

import (
	"errors"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/rules"
)

// ErrKey is a rule key that is not the canonical text of a pattern. It is never shown or logged with the key.
var ErrKey = errors.New("storedrule: stored rule key is not canonical")

// Pattern is the pattern of a rule_key as the database holds it.
//
// rules.Parse judges what a person types, by the public suffix list and the IDNA tables of the day. A key that passed them when
// it was saved must not stop its whole profile from compiling, or be left out of a check, because a newer list reads it
// differently: what it means on the node is its labels, and those are in the key. So a name is rebuilt from the canonical text
// alone and judged only for that (TestPatternMatchesParse holds it to Parse on every token of the shared vectors). Geo tokens
// depend on no table.
func Pattern(key string) (rules.Pattern, error) {
	if key == "" {
		return rules.Pattern{}, ErrKey
	}
	switch key[0] {
	case '!', '@', '#':
		return rules.Parse(key)
	}
	// The bytes a canonical key can hold (names.ParseUser refuses the rest, so it has no escape to undo).
	for i := 0; i < len(key); i++ {
		c := key[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '*') {
			return rules.Pattern{}, ErrKey
		}
	}
	labels := strings.Split(key, ".")
	star := -1
	for i, l := range labels {
		switch n := strings.Count(l, "*"); {
		case n == 0:
		case n > 1 || star >= 0:
			return rules.Pattern{}, ErrKey
		default:
			star = i
		}
	}
	// A star in the last label would leave no suffix to index the pattern by.
	if star == len(labels)-1 {
		return rules.Pattern{}, ErrKey
	}
	full, err := names.FromString(key)
	// FromString forgives a trailing dot and reads "" as the root; a canonical key has neither.
	if err != nil || full.Labels() != len(labels) {
		return rules.Pattern{}, ErrKey
	}
	p := rules.Pattern{Kind: rules.KindDomain, Wire: append([]byte(nil), full.Wire()...), Labels: full.Labels(), LitLabels: full.Labels()}
	if star >= 0 {
		p.Kind, p.LitLabels = rules.KindGlob, len(labels)-1-star
		if star == 0 && labels[0] == "*" {
			p.Kind = rules.KindSubdomains
			p.Wire = append([]byte(nil), full.SuffixWire(p.LitLabels)...)
		}
	}
	for i := 0; i < full.Labels(); i++ {
		for _, c := range full.Label(i) {
			if c != '*' {
				p.LitBytes++
			}
		}
	}
	return p, nil
}

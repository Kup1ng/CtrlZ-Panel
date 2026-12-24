package importer

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// The real data run accepts what a panel would accept. Catches: a JudgeFirst that skips a rule of 6.2 (the empty body, the header,
// the date) or a hold of 6.3 (the licence hash, the expected range), so that the run reports a source as good that a panel holds.
func TestJudgeFirstAppliesTheRulesOfAFirstRevision(t *testing.T) {
	licence := []byte("MIT licence")
	sum := sha256.Sum256(licence)
	reg, err := source.Parse([]byte(fmt.Sprintf(`version: 1
defs: {}
sources:
  - id: one/a
    class: filters
    urls: [https://a.example.org/a.txt]
    format: domains
    licence: MIT
    licence_url: https://a.example.org/LICENSE
    licence_sha256: %s
    notice: "n"
    expect: {min: 2, max: 1000}
    max_bytes: 4096
    match: suffix
    header: {required: ["Last modified"], date_form: hagezi}
    announced: "2026-12-01"
modes: {}
`, hex.EncodeToString(sum[:]))))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := reg.Get("one/a")
	now := time.Date(2026, 12, 15, 12, 0, 0, 0, time.UTC)
	const dated = "# Last modified: 14 Dec 2026 07:00 UTC\n"
	judge := func(body string, lic []byte) FirstRevision {
		t.Helper()
		var b bytes.Buffer
		w := gzip.NewWriter(&b)
		_, _ = io.WriteString(w, body)
		_ = w.Close()
		got, err := JudgeFirst(context.Background(), reg, s, []io.Reader{&b}, lic, now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	got := judge(dated+"a.example\nb.example\n", licence)
	if got.Refused != "" || len(got.Holds) != 0 || got.Entries != 2 || got.Modified.IsZero() || len(got.Digest) != 32 {
		t.Fatalf("a good body: %+v", got)
	}
	if got := judge(dated+"a.example\nb.example\n", []byte("another licence")); !slices.Contains(got.Holds, reasonLicence) {
		t.Errorf("a changed licence: %+v", got)
	}
	if got := judge(dated+"a.example\n", licence); !slices.Contains(got.Holds, reasonRange) {
		t.Errorf("below expect: %+v", got)
	}
	for word, body := range map[string]string{
		"empty":    dated,
		"header":   "a.example\nb.example\n",
		"bad_date": "# Last modified: 20 Dec 2026 07:00 UTC\na.example\nb.example\n",
	} {
		if got := judge(body, licence); got.Refused != word {
			t.Errorf("%s: refused = %q (%+v)", word, got.Refused, got)
		}
	}
}

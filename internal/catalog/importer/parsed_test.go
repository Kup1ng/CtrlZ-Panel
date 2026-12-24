package importer

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// What the real data run of 2026-12-24 refused, read through the importer's own rules (6.2, 6.3).

func gzipped(body string) io.Reader {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	_, _ = io.WriteString(w, body)
	_ = w.Close()
	return &b
}

// The four files of New Domains are built minutes apart and are one revision; a file of another build refuses all four. Catches: the
// rule of equal Versions, which refused every revision upstream published, and a bound that lets a file of another day in.
func TestJudgeFirstTakesNewDomainsOfOneGeneration(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := reg.Get("hagezi-nrd")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	at := time.Date(2026, 12, 24, 6, 43, 0, 0, time.UTC)
	judge := func(offsets ...time.Duration) FirstRevision {
		t.Helper()
		var files []io.Reader
		for i, d := range offsets {
			v := at.Add(d)
			files = append(files, gzipped(fmt.Sprintf("# Last modified: %s\n# Version: %s.25\nweek%d.example\n",
				v.Format("2 Jan 2006 15:04 UTC"), v.Format("2006.0102.1504"), i)))
		}
		got, err := JudgeFirst(context.Background(), reg, s, files, []byte("licence"), now)
		if err != nil {
			t.Fatal(err)
		}
		return got
	}
	for name, offsets := range map[string][]time.Duration{
		"minutes apart": {0, time.Minute, 3 * time.Minute, 5 * time.Minute},
		"at the bound":  {0, 0, 0, check.NRDVersionSpread},
	} {
		if got := judge(offsets...); got.Refused != "" || got.Entries != 4 {
			t.Errorf("%s: %+v", name, got)
		}
	}
	for name, offsets := range map[string][]time.Duration{
		"past the bound":              {0, 0, 0, check.NRDVersionSpread + time.Minute},
		"the build of the day before": {0, -24 * time.Hour, 0, 0},
		"spread around the first":     {0, -90 * time.Minute, 90 * time.Minute, 0},
	} {
		if got := judge(offsets...); got.Refused != "files" {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A domain list's bare addresses are dropped and counted; a list of addresses alone blocks nothing and is refused as empty. Catches:
// the addresses held as bad lines, and an address-only list accepted as a revision of no entry.
func TestJudgeFirstDropsAddressLines(t *testing.T) {
	reg, err := source.Load()
	if err != nil {
		t.Fatal(err)
	}
	s, _ := reg.Get("ut1/drogue")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	var names, addresses strings.Builder
	for i := range 200 {
		fmt.Fprintf(&names, "shop%d.example\n", i)
		fmt.Fprintf(&addresses, "192.0.2.%d\n", i)
	}
	got, err := JudgeFirst(context.Background(), reg, s, []io.Reader{gzipped(names.String() + addresses.String())}, []byte("licence"), now)
	if err != nil {
		t.Fatal(err)
	}
	if got.Refused != "" || got.Entries != 200 || got.Addresses != 200 || got.Bad != 0 || strings.Contains(strings.Join(got.Holds, " "), reasonParseRate) {
		t.Errorf("names and addresses: %+v", got)
	}
	got, err = JudgeFirst(context.Background(), reg, s, []io.Reader{gzipped(addresses.String())}, []byte("licence"), now)
	if err != nil || got.Refused != lastErrEmpty {
		t.Errorf("addresses alone: %+v %v", got, err)
	}
}

// The count of the allow rules left out, and of what the wildcard ones took, is stored with the revision. Catches: a count the
// parser makes and the revision loses.
func TestUnreadAllowRulesAreStoredWithTheRevision(t *testing.T) {
	r := newRigWith(t, baseMap(), "adguard-dns")
	var b strings.Builder
	b.WriteString("! Title: fixture\n! Last modified: " + t0.Add(-time.Hour).Format("2006-01-02T15:04:05.000Z") + "\n")
	b.WriteString("@@/banner[0-9]+/\n@@||b0.example^\n@@||ads*.b.example^\n||ads1.b.example^\n")
	for i := range 10_000 {
		fmt.Fprintf(&b, "||b%d.example^\n", i)
	}
	res := r.importFilters(fetchOf(t, source.ClassFilters, "adguard-dns", testLicence, t0, b.String()))
	rev := r.acceptedOf("adguard-dns")
	if res.Outcome() != updates.OutcomeActivated || rev == nil {
		t.Fatalf("outcome %v code %q source %+v", res.Outcome(), res.Code(), r.db.sources["adguard-dns"])
	}
	cn := parseCounts(rev.Counts)
	if cn.UnreadExceptions != 1 || cn.Entries != 9_999 || !strings.Contains(string(rev.Counts), `"unread_exceptions":1`) ||
		cn.PatternRemoved != 1 || !strings.Contains(string(rev.Counts), `"pattern_removed":1`) {
		t.Errorf("counts %s", rev.Counts)
	}
}

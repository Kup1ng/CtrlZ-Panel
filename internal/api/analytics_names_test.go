package api

import (
	"encoding/csv"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/names"

	"github.com/Kup1ng/CtrlZ-Panel/internal/analytics"
)

// wireText is the text the hub stores for a name of these labels (hubingest judge.go).
func wireText(t *testing.T, labels ...[]byte) string {
	t.Helper()
	var w []byte
	for _, l := range labels {
		w = append(append(w, byte(len(l))), l...)
	}
	n, err := names.FromCanonicalWire(append(w, 0))
	if err != nil {
		t.Fatal(err)
	}
	return n.String()
}

// The two ways a name leaves the log besides the page's JSON: the CSV file and the live view. A name is whatever a device asked
// for, so one label of every byte value goes through both (T-405). The names reach the store as the escaped text of the wire name,
// which this builds as the hub does; that the real server keeps that text is the hub's container test.
//
// Mutations it catches: a CSV cell that is not quoted or loses a backslash; a name that begins a spreadsheet formula written
// without its apostrophe; an event of the live view that carries a raw newline, which would end the event in the middle.
func TestNamesWithEveryByteInTheCSVAndTheLiveView(t *testing.T) {
	var shown []string
	for b := 0; b < 256; b++ {
		shown = append(shown, wireText(t, []byte{byte(b), 'z'}, []byte("example")))
	}
	shown = append(shown, wireText(t, make([]byte, 63), make([]byte, 63), make([]byte, 63), make([]byte, 61)),
		wireText(t, []byte(`=1+1,"x"`)), wireText(t, []byte("-1"), []byte("example")))

	loc := time.UTC
	rows := make([]analytics.LogRow, len(shown))
	for i, n := range shown {
		rows[i] = analytics.LogRow{TS: time.Unix(1_700_000_000, 0), RowID: uint64(i), Qname: n, CNAMEChain: []string{n, shown[0]}, Action: "block"}
	}

	domain, chain := slices.Index(csvHeader(), "domain"), slices.Index(csvHeader(), "cname_chain")
	for i, r := range rows {
		rec, err := csv.NewReader(strings.NewReader(csvLine(r, loc))).Read()
		if err != nil || len(rec) != len(csvHeader()) {
			t.Fatalf("the line of %.40q: %d cells, %v", shown[i], len(rec), err)
		}
		want := shown[i]
		if strings.HasPrefix(want, "-") {
			want = "'" + want
		}
		if rec[domain] != want {
			t.Errorf("the domain cell is %.60q, want %.60q", rec[domain], want)
		}
		if got := strings.TrimPrefix(rec[chain], "'"); got != shown[i]+" "+shown[0] {
			t.Errorf("the chain cell is %.60q", got)
		}
		if first := rec[domain][:1]; strings.ContainsAny(first, "=+-@\t\r") {
			t.Errorf("a cell begins a formula: %.40q", rec[domain])
		}
	}

	// The stream sends what fits in one event and goes on from there, as its loop does.
	var seen []string
	for from := 0; from < len(rows); {
		data, last := rowsEvent(rows[from:])
		if strings.ContainsAny(data, "\r\n") {
			t.Fatal("an event of the live view holds a line break")
		}
		var got struct {
			Rows []struct {
				Qname      string   `json:"qname"`
				CnameChain []string `json:"cname_chain"`
			} `json:"rows"`
		}
		if err := json.Unmarshal([]byte(data), &got); err != nil || len(got.Rows) != last+1 {
			t.Fatalf("the event from row %d: %d rows for last=%d, %v", from, len(got.Rows), last, err)
		}
		for _, g := range got.Rows {
			seen = append(seen, g.Qname)
			if len(g.CnameChain) != 2 || g.CnameChain[0] != g.Qname {
				t.Fatalf("the chain of %.40q is %d names", g.Qname, len(g.CnameChain))
			}
		}
		from += last + 1
	}
	if !slices.Equal(seen, shown) {
		t.Errorf("the live view showed %d names, want the %d that were stored, in order", len(seen), len(shown))
	}
}

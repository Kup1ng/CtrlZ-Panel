package hubingest

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// T405-r1-1: the refusal counters had no reader. The state loop now writes what they gained, at most once a minute, by closed name and
// with no tenant, Endpoint or node in the line.
func TestStatLogWritesRefusalsOncePerMinuteWithClosedNames(t *testing.T) {
	var buf bytes.Buffer
	now := time.Unix(1_700_000_000, 0)
	l := newStatLog(slog.New(slog.NewJSONHandler(&buf, nil)), func() time.Time { return now })
	var st stats
	st.add("refused_"+rPair, 3)
	st.add("refused_"+rCeiling, 5)
	st.add("not_a_known_counter", 1)

	l.write(st.snapshot())
	out := buf.String()
	for _, want := range []string{`"counter":"refused_row_pair"`, `"added":3`, `"counter":"refused_row_ceiling"`, `"added":5`, `"counter":"invalid"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the first round lacks %s: %s", want, out)
		}
	}
	if strings.Contains(out, "not_a_known_counter") {
		t.Errorf("a name off the closed set was logged as itself: %s", out)
	}

	// Inside the minute nothing is written, however much the counter rises.
	buf.Reset()
	st.add("refused_"+rPair, 100)
	now = now.Add(20 * time.Second)
	l.write(st.snapshot())
	if buf.Len() != 0 {
		t.Errorf("a line inside the minute: %s", buf.String())
	}

	// After it the rise is written once, and a counter that did not move is not.
	now = now.Add(41 * time.Second)
	l.write(st.snapshot())
	out = buf.String()
	if strings.Count(out, "\n") != 1 || !strings.Contains(out, `"counter":"refused_row_pair"`) || !strings.Contains(out, `"added":100`) || !strings.Contains(out, `"total":103`) {
		t.Errorf("the second round is not the one rise of refused_row_pair: %s", out)
	}

	// A counter that fell (a piece judged again takes its charges back) is not a rise when it is made again.
	buf.Reset()
	st.sub("refused_"+rPair, 50)
	now = now.Add(2 * time.Minute)
	l.write(st.snapshot())
	if buf.Len() != 0 {
		t.Errorf("a fall was written: %s", buf.String())
	}
	st.add("refused_"+rPair, 50)
	now = now.Add(2 * time.Minute)
	l.write(st.snapshot())
	if !strings.Contains(buf.String(), `"added":50`) {
		t.Errorf("the rise after a fall is not counted from the lower mark: %s", buf.String())
	}
}

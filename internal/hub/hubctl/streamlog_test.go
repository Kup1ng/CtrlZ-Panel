package hubctl

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
)

func TestStreamLinesAreBoundedPerNodeAndSayWhatTheyLeftOut(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo}))
	now := time.Unix(1_800_000_000, 0)
	l := newStreamLog(log, func() time.Time { return now })
	a, b := uuid.UUID{1}, uuid.UUID{2}

	// A node that reconnects every second for a minute: one line of each kind, and the other node's lines are its own.
	for i := 0; i < 60; i++ {
		l.opened(a)
		l.closed(a, reasonNoHeartbeat, time.Second)
		now = now.Add(time.Second)
	}
	l.opened(b)
	l.closed(b, reasonReplaced, time.Second)
	out := buf.String()
	if got := strings.Count(out, "node stream opened"); got != 2 {
		t.Fatalf("%d open lines, want one for each node:\n%s", got, out)
	}
	if got := strings.Count(out, "node stream closed"); got != 2 {
		t.Fatalf("%d close lines, want one for each node:\n%s", got, out)
	}
	if !strings.Contains(out, "reason=no_heartbeat") || !strings.Contains(out, "reason=replaced") {
		t.Fatalf("the reason class is missing:\n%s", out)
	}
	// A minute on, the next line says how many it left out.
	buf.Reset()
	now = now.Add(time.Second)
	l.opened(a)
	if !strings.Contains(buf.String(), "left_out=59") {
		t.Fatalf("the line after the minute does not count what it left out:\n%s", buf.String())
	}
}

func TestAReasonOffTheListIsNotWritten(t *testing.T) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, nil))
	l := newStreamLog(log, func() time.Time { return time.Unix(1_800_000_000, 0) })
	l.closed(uuid.UUID{1}, endReason("rm -rf of the peer's choosing"), time.Second)
	if strings.Contains(buf.String(), "rm -rf") || !strings.Contains(buf.String(), "reason=invalid") {
		t.Fatalf("an unlisted reason reached the log: %s", buf.String())
	}
}

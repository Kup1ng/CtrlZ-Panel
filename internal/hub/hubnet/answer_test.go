package hubnet

import (
	"bytes"
	"context"
	"testing"
	"time"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hublimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

type reader struct{ *bytes.Reader }

func (reader) Close() error { return nil }

// Reading stops while 4 MiB of a node's upload are read and not answered, and goes on when the handler answers (5.1): a slow disk or a
// slow Postgres stalls the node and never fills the hub's memory.
func TestAnUploadStreamStopsReadingWhile4MiBAreUnanswered(t *testing.T) {
	now := time.Now()
	k := hublimit.NewKeyed(1<<30, 1<<30, func() time.Time { return now }) // the rate is not what this test is about
	g := newAnswerGauge()
	ctx, cancel := context.WithCancel(withAnswers(context.Background(), g))
	defer cancel()
	rb := &rateBody{rc: reader{bytes.NewReader(make([]byte, 8<<20))}, k: k, key: "n", ctx: ctx, ans: g}
	buf := make([]byte, 64<<10)
	read := 0
	for read < UploadUnansweredBytes {
		n, err := rb.Read(buf)
		if err != nil {
			t.Fatal(err)
		}
		read += n
	}
	done := make(chan int, 1)
	go func() { n, _ := rb.Read(buf); done <- n }()
	if !g.full() {
		t.Fatal("the gauge is not full with 4 MiB unanswered")
	}
	if _, went := testwait.TryReceive(done, 150*time.Millisecond); went {
		t.Fatal("a read went through with 4 MiB unanswered")
	}
	// The handler answers one message of 1 MiB: reading goes on.
	b := &telemetryv1.LogBatch{Sealed: make([]byte, 1<<20)}
	Answered(ctx, SizeOf(b))
	if n := testwait.Receive(t, done, 5*time.Second, "answering to let reading go on"); n == 0 {
		t.Fatal("the read returned nothing")
	}
}

func TestAnsweredOnAStreamWithNoGaugeDoesNothing(t *testing.T) {
	Answered(context.Background(), 1<<20) // must not panic
}

func TestTheLogBodyHasItsOwnReaderAtSixteenMiBASecond(t *testing.T) {
	l := NewRootLimits(time.Now)
	if l.LogBytes == nil || l.LogBytes == l.NodeBytes {
		t.Fatal("UploadLogs has no reader of its own")
	}
	if LogBytesPerSec != 16<<20 || LogBytesBurst != 4<<20 || NodeBytesPerSec != 2<<20 {
		t.Fatal("the numbers of 5.1: 16 MiB a second with a burst of 4 MiB for UploadLogs, 2 MiB a second for the rest")
	}
	// The log reader takes 4 MiB at once and then waits; the node reader's burst is its own.
	if !l.LogBytes.AllowN("n", 4<<20) || l.LogBytes.AllowN("n", 4<<20) {
		t.Fatal("the burst of the log reader is 4 MiB")
	}
	if !l.NodeBytes.AllowN("n", 16<<20) {
		t.Fatal("a drain of logs spent the budget of the Heartbeats")
	}
}

package hubtel

import (
	"testing"
	"time"

	"github.com/google/uuid"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
)

// A hub that waits for the log of a restore knows no Endpoint, so an activity batch it took would be dropped by the pair rule
// behind a durable Ack, and the node would forget it. The stream is refused instead, and works once the view can judge.
func TestActivityIsLeftWithTheNodeWhileTheHubCannotJudgeIt(t *testing.T) {
	w := newWorld(t)
	ready := false
	w.tel.cfg.Ready = func() bool { return ready }
	ep := id(10)
	w.dir.pair[ep], w.dir.cap[ep] = []uuid.UUID{id(1)}, 5

	s := newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](id(1))
	s.in <- activityBatch(ep, "laptop", bucket(w, time.Minute), nil)
	done := make(chan error, 1)
	go func() { done <- w.tel.ReportActivity(s) }()
	select {
	case err := <-done:
		if status.Code(err) != codes.Unavailable {
			t.Fatalf("the refusal: %v", err)
		}
	case a := <-s.out:
		t.Fatalf("a hub that cannot judge acknowledged %+v", a) // Mutation: the batch is taken and dropped by the pair rule.
	case <-time.After(5 * time.Second):
		t.Fatal("the stream was neither refused nor answered")
	}

	ready = true
	s = newUp[telemetryv1.ActivityBatch, telemetryv1.Ack](id(1))
	s.in <- activityBatch(ep, "laptop", bucket(w, time.Minute), nil)
	go func() { done <- w.tel.ReportActivity(s) }()
	select {
	case a := <-s.out:
		if !a.Durable {
			t.Fatalf("ack %+v", a)
		}
	case err := <-done:
		t.Fatalf("a ready hub ended the stream: %v", err) // Mutation: the gate stays shut.
	case <-time.After(5 * time.Second):
		t.Fatal("no ack from a ready hub")
	}
	s.cancel()
	<-done
}

package hubctl

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
)

// sendFailStream is a stream whose every write fails; the embedded ServerStream is nil because writeLoop touches only
// Send and Context.
type sendFailStream struct {
	grpc.ServerStream
	ctx context.Context
}

func (s sendFailStream) Context() context.Context          { return s.ctx }
func (s sendFailStream) Send(*hubv1.HubMessage) error      { return errors.New("broken pipe") }
func (s sendFailStream) Recv() (*hubv1.NodeMessage, error) { return nil, errors.New("unused") }

// Which of the two loops notices a broken connection first is a race, so a write that fails on a stream whose own
// context is already gone must close as node_closed (what the reader would say), and only a write that fails on a live
// stream is send_failed.
func TestAFailedWriteIsSendFailedOnlyOnALiveStream(t *testing.T) {
	for name, tc := range map[string]struct {
		cancelled bool
		want      endReason
	}{
		"the stream's context is gone": {true, reasonNodeClosed},
		"the stream is live":           {false, reasonSendFailed},
	} {
		t.Run(name, func(t *testing.T) {
			sctx, cancelStream := context.WithCancel(context.Background())
			defer cancelStream()
			if tc.cancelled {
				cancelStream()
			}
			s := &Server{cfg: Config{QueueBytes: 1 << 20}}
			ss := newSession(s, [16]byte{1}, nil, nil, func() {})
			if !ss.put(&hubv1.HubMessage{}, false) {
				t.Fatal("the queue refused a message")
			}
			ss.writeLoop(sctx, sendFailStream{ctx: sctx})
			got := ss.why.Load()
			if got == nil || *got != tc.want {
				t.Fatalf("the stream ended for %v, want %s", got, tc.want)
			}
		})
	}
}

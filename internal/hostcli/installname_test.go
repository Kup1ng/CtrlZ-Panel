package hostcli

import (
	"bytes"
	"context"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// Ctrl-C at the username prompt (p7-admin-ops 10.10.1 item 1 step 5). cmd/ctrlz-host turns INT into the cancel of the context and keeps
// later ones, so the prompt has to end on the cancel: a Read of a terminal never does.

func askName(ctx context.Context, stdin io.Reader) (name string, code int, stderr string) {
	var errb bytes.Buffer
	name, code = adminUsername(ctx, Env{Stdin: stdin, Stderr: &errb}, "")
	return name, code, errb.String()
}

// The operator presses Ctrl-C and nothing else: the Read stays blocked for good.
func TestInstallPromptEndsWhenTheRunIsStoppedWhileItWaits(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type answer struct {
		name, stderr string
		code         int
	}
	done := make(chan answer, 1)
	go func() {
		name, code, stderr := askName(ctx, r)
		done <- answer{name, stderr, code}
	}()
	// A Write to a pipe returns when a Read has taken it: the prompt is now waiting for the rest of the line.
	if _, err := w.Write([]byte("lab")); err != nil {
		t.Fatal(err)
	}
	cancel()
	got := testwait.Receive(t, done, 30*time.Second, "the prompt to end on the cancel")
	if got.code != ExitFailed || got.name != "" {
		t.Fatalf("exit %d, name %q", got.code, got.name)
	}
	if !strings.Contains(got.stderr, stoppedNameText) || strings.Contains(got.stderr, "use it to sign in") {
		t.Errorf("stderr: %q", got.stderr)
	}
}

// stopThenType is a Ctrl-C followed by a typed name: the cancel has happened by the time the first byte of the name is read.
type stopThenType struct {
	cancel context.CancelFunc
	r      io.Reader
}

func (s *stopThenType) Read(p []byte) (int, error) {
	s.cancel()
	return s.r.Read(p)
}

func TestInstallPromptTakesNoNameTypedAfterTheStop(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	name, code, stderr := askName(ctx, &stopThenType{cancel, strings.NewReader("labadmin\n")})
	if code != ExitFailed || name != "" || !strings.Contains(stderr, stoppedNameText) {
		t.Fatalf("exit %d, name %q, stderr %q", code, name, stderr)
	}
}

// Without a stop the prompt answers as before, so the two tests above cannot pass by refusing everything.
func TestInstallPromptTakesTheNameWhenTheRunGoesOn(t *testing.T) {
	name, code, stderr := askName(context.Background(), strings.NewReader("labadmin\n"))
	if code != ExitOK || name != "labadmin" || strings.Contains(stderr, "stopped") {
		t.Fatalf("exit %d, name %q, stderr %q", code, name, stderr)
	}
}

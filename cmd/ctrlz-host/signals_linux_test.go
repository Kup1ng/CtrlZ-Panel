//go:build linux

package main

import (
	"context"
	"os"
	"os/signal"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// A process that started with SIGHUP ignored (nohup, setsid with the signal ignored) keeps ignoring it: the run goes on when the session drops (JNS1-1). One that did
// not ignore it is stopped by it, so an interactive run still cleans up.
func TestSighupIsAStopSignalOnlyWhenNotIgnored(t *testing.T) {
	has := func() bool {
		for _, s := range stopSignals() {
			if s == hangup {
				return true
			}
		}
		return false
	}
	signal.Reset(hangup)
	if !has() {
		t.Fatal("SIGHUP does not stop a run that did not ignore it")
	}
	signal.Ignore(hangup)
	defer signal.Reset(hangup)
	if has() {
		t.Fatal("SIGHUP is a stop signal in a process that started with it ignored")
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals()...)
	defer stop()
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(hangup); err != nil {
		t.Fatal(err)
	}
	// An absence is asserted by waiting for the presence that must not come.
	if testwait.Holds(200*time.Millisecond, 10*time.Millisecond, func() bool { return ctx.Err() != nil }) {
		t.Fatal("the run was cancelled by a SIGHUP it should have ignored")
	}
}

// `os upgrade` runs apt and must live to record its end after the session that started it is gone; the other commands keep Go's
// default, so `ctrlz logs ... | head` still ends. Mutation: catching SIGPIPE for every command, or for none.
func TestOnlyOSCommandsOutliveTheirTerminal(t *testing.T) {
	if !outlivesItsTerminal([]string{"os", "upgrade", "set.ctrlz"}) {
		t.Error("os upgrade dies with its terminal")
	}
	for _, args := range [][]string{nil, {"doctor"}, {"upgrade", "f"}, {"status"}} {
		if outlivesItsTerminal(args) {
			t.Errorf("%v outlives its terminal", args)
		}
	}
}

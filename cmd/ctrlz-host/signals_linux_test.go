//go:build linux

package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"
	"testing"
	"time"
)

// A process that started with SIGHUP ignored (nohup, setsid with the signal ignored) keeps ignoring it: the run goes on when the session drops (JNS1-1). One that did
// not ignore it is stopped by it, so an interactive run still cleans up.
func TestSighupIsAStopSignalOnlyWhenNotIgnored(t *testing.T) {
	has := func() bool {
		for _, s := range stopSignals() {
			if s == syscall.SIGHUP {
				return true
			}
		}
		return false
	}
	signal.Reset(syscall.SIGHUP)
	if !has() {
		t.Fatal("SIGHUP does not stop a run that did not ignore it")
	}
	signal.Ignore(syscall.SIGHUP)
	defer signal.Reset(syscall.SIGHUP)
	if has() {
		t.Fatal("SIGHUP is a stop signal in a process that started with it ignored")
	}
	ctx, stop := signal.NotifyContext(context.Background(), stopSignals()...)
	defer stop()
	if err := syscall.Kill(os.Getpid(), syscall.SIGHUP); err != nil {
		t.Fatal(err)
	}
	select {
	case <-ctx.Done():
		t.Fatal("the run was cancelled by a SIGHUP it should have ignored")
	case <-time.After(200 * time.Millisecond):
	}
}

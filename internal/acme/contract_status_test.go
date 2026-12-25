package acme_test

import (
	"context"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
)

// The certificate row of update_status (5.10 item 7). Over Postgres this is what holds that the worker's role may write the row, that
// the column takes each state word the issuer has and every code it writes, and that an empty value clears the column.
//
// Mutations: a state word the check of the column refuses; a time left in place when the issuer says there is none; `enabled` named
// by the statement; the stored last try lost to a restarted worker that has asked nothing.
func TestContractClassStatus(t *testing.T) {
	forBothStores(t, func(t *testing.T, f fixture) {
		ctx := context.Background()
		same := func(step string, want acme.ClassStatus) {
			t.Helper()
			got := f.status()
			if out, changed := acme.MergeStatus(got, want); changed {
				t.Fatalf("%s: the row is %+v, want %+v (merge %+v)", step, got, want, out)
			}
		}
		at := time.Now().UTC().Add(-time.Hour).Truncate(time.Microsecond)
		full := acme.ClassStatus{State: acme.ClassFailing, Online: true, LastOKAt: &at, LastTryAt: &at, NextTryAt: &at, Failures: 2, LastError: acme.CodeRateLimited}
		if err := f.store.SaveStatus(ctx, full); err != nil {
			t.Fatal(err)
		}
		same("a full row", full)
		for _, s := range []acme.ClassState{acme.ClassStale, acme.ClassOff, acme.ClassNever, acme.ClassOK, acme.ClassFailing} {
			full.State = s
			if err := f.store.SaveStatus(ctx, full); err != nil {
				t.Fatalf("state %s: %v", s, err)
			}
			same(string(s), full)
		}
		if err := f.store.SaveStatus(ctx, acme.ClassStatus{State: acme.ClassOff}); err != nil {
			t.Fatal(err)
		}
		got := f.status()
		if got.State != acme.ClassOff || got.Online || got.LastOKAt != nil || got.NextTryAt != nil || got.Failures != 0 || got.LastError != "" {
			t.Fatalf("empty values did not clear the row: %+v", got)
		}
		if got.LastTryAt == nil || !got.LastTryAt.Equal(at) {
			t.Fatalf("last try %v, want %v kept", got.LastTryAt, at)
		}
	})
}

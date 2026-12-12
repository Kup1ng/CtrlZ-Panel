package backup

import (
	"context"
	"io"
	"strings"
	"testing"
)

type recRunner struct {
	calls [][]string
	stdin string
	out   string
}

func (r *recRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}
func (r *recRunner) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if in != nil {
		b, _ := io.ReadAll(in)
		r.stdin = string(b)
	}
	return []byte(r.out), nil
}

// The statement reaches psql on standard input and never as an argument, rows are split on the bar, and a staging name that could
// leave its directory is refused before any program starts.
func TestScriptPG(t *testing.T) {
	r := &recRunner{out: "7512345678901234567|18.7\n138|x\n"}
	pg := ScriptPG{Run: r, Script: "/s/host-backup.sh"}
	rows, err := pg.Query(context.Background(), "SELECT 1")
	if err != nil || len(rows) != 2 || rows[0][1] != "18.7" || rows[1][0] != "138" {
		t.Fatalf("%v %v", rows, err)
	}
	if r.stdin != "SELECT 1" || strings.Join(r.calls[0], " ") != "sh /s/host-backup.sh psql" {
		t.Fatalf("calls %v stdin %q", r.calls, r.stdin)
	}
	r.calls = nil
	if err := pg.BaseBackup(context.Background(), "base-20261201T100000Z-1"); err != nil {
		t.Fatal(err)
	}
	if len(r.calls) != 2 || r.calls[0][2] != "basebackup" || r.calls[1][2] != "verifybackup" {
		t.Fatalf("calls %v", r.calls)
	}
	r.calls = nil
	for _, bad := range []string{"", "../x", "a/b", "-x", ".hidden", "a b"} {
		if pg.BaseBackup(context.Background(), bad) == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	if len(r.calls) != 0 {
		t.Fatal("a refused name started a program")
	}
}

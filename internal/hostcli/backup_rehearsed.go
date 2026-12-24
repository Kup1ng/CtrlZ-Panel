package hostcli

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/rehearse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
)

// rehearsedNS (a function: a package-level value would be mutable state) makes the id of the ops_runs row of a remote record: made from its hash, so the same file given twice is the same row (an upsert) and two records are two.
func rehearsedNS() uuid.UUID { return uuid.MustParse("6d1e3b9a-0f5c-4a57-9a43-52a0c1e0b7d1") }

// runBackupRehearsed is `ctrlz-host backup rehearsed FILE` (p7-admin-ops 9.10): the real rehearsal runs from the off-site copy on another machine, which writes a
// record file; the server takes it here, checks it as strictly as its own, keeps a copy beside its own records, and writes one ok `rehearsal` row with the file's
// SHA-256. Without it a good rehearsal there could never move the due date and `rehearsal_late` would stay raised. Only a good record is taken (ParseRecord).
// A machine with no panel gives one too (J4, 9.13 item 20): its check 5 replays the facts of a recovery to the end of its own copy and its check 7 restores into a
// ClickHouse of the rig's own, so the owner's identity never has to reach the live server. It reads one regular file, no link, and never prints a line of it.
func runBackupRehearsed(ctx context.Context, e Env, args []string) int {
	if len(args) != 1 {
		return backupUsage(e)
	}
	b, err := readRecordFile(args[0])
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup rehearsed: %v\n", err)
		return ExitFailed
	}
	rep, err := rehearse.ParseRecord(b, e.Now())
	if err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup rehearsed: %v\n", err)
		return ExitFailed
	}
	be, bd := e.backupEnv("backup rehearsed")
	if err := keepRemoteRecord(bd.Paths.Ops, rep, b); err != nil {
		fmt.Fprintf(e.Stderr, "ctrlz-host backup rehearsed: the record could not be kept: %v\n", err)
		return ExitFailed
	}
	started, _ := time.Parse("2006-01-02T15:04:05Z", rep.Started)
	finished, _ := time.Parse("2006-01-02T15:04:05Z", rep.Finished)
	id := uuid.NewSHA1(rehearsedNS(), []byte(rep.SHA256)).String()
	if err := be.RecordRunID(ctx, id, opsrec.KindRehearsal, started, finished, nil, backup.RunDetail(rep.Detail())); err != nil {
		fmt.Fprintln(e.Stderr, "ctrlz-host backup rehearsed: the run record was not written")
		return ExitFailed
	}
	fmt.Fprintf(e.Stdout, "the rehearsal of %s is recorded (sha256 %s)\n", rep.Finished, rep.SHA256)
	return ExitOK
}

func readRecordFile(path string) ([]byte, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, fmt.Errorf("the record file cannot be read")
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("the record file is not a regular file")
	}
	if fi.Size() > rehearse.MaxRecord {
		return nil, fmt.Errorf("the record file is over its size limit")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("the record file cannot be read")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, rehearse.MaxRecord+1))
	if err != nil || len(b) > rehearse.MaxRecord {
		return nil, fmt.Errorf("the record file cannot be read")
	}
	return b, nil
}

// keepRemoteRecord copies the record into Ops/rehearsals under a name of its own (0600, by O_EXCL), so the server's directory holds every record its rows name. The
// same bytes twice are one file; another content under the same name is an error.
func keepRemoteRecord(ops string, rep rehearse.Report, b []byte) error {
	dir := filepath.Join(ops, "rehearsals")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	t, _ := time.Parse("2006-01-02T15:04:05Z", rep.Finished)
	name := filepath.Join(dir, "rehearsal-"+t.UTC().Format("20060102T150405Z")+"-remote-"+rep.SHA256[:12]+".json")
	f, err := os.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return nil // the same record: its name holds its hash
	}
	if err != nil {
		return err
	}
	_, werr := f.Write(b)
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(name)
	}
	return werr
}

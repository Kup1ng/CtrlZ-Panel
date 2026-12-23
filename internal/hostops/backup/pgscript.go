package backup

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// DefaultBackupScript is scripts/host-backup.sh of the current release: the verbs of the PostgreSQL container (9.2).
const DefaultBackupScript = "/opt/ctrlz/current/scripts/host-backup.sh"

// ScriptPG is the real PG: every call is a verb of host-backup.sh, started by `sh` through the host tool's Runner, the one seam by
// which the tool starts a program.
type ScriptPG struct {
	Run    hostops.Runner
	Script string
}

var stagingNameRe = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z._-]{0,100}$`)

func (s ScriptPG) script() string {
	if s.Script != "" {
		return s.Script
	}
	return DefaultBackupScript
}

// Query implements PG. The statement goes on standard input, so it never appears in a process list, and psql prints rows of
// fields joined by `|` (a statement of ours never selects a text with a bar in it: names, numbers and counts only).
func (s ScriptPG) Query(ctx context.Context, sql string) ([][]string, error) {
	out, err := s.Run.RunStdin(ctx, strings.NewReader(sql), "sh", s.script(), "psql")
	if err != nil {
		return nil, fmt.Errorf("backup: the database query failed (%d)", hostops.ExitCode(err))
	}
	var rows [][]string
	for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
		if line == "" {
			continue
		}
		rows = append(rows, strings.Split(line, "|"))
	}
	return rows, nil
}

// BaseBackup implements PG: pg_basebackup, then pg_verifybackup on its result (9.2).
func (s ScriptPG) BaseBackup(ctx context.Context, name string) error {
	if !stagingNameRe.MatchString(name) {
		return errors.New("backup: not a staging name")
	}
	for _, verb := range []string{"basebackup", "verifybackup"} {
		if _, err := s.Run.Run(ctx, "sh", s.script(), verb, name); err != nil {
			return fmt.Errorf("backup: %s failed (%d)", verb, hostops.ExitCode(err))
		}
	}
	return nil
}

// AuditHash implements PG. The id is a number the host tool formats itself (it comes from a line of its own signed catalog), so nothing
// but digits reaches the statement.
func (s ScriptPG) AuditHash(ctx context.Context, id int64) (string, bool, error) {
	if id < 1 {
		return "", false, errors.New("backup: not an audit id")
	}
	out, err := s.Run.RunStdin(ctx, strings.NewReader("SELECT encode(entry_hash, 'hex') FROM ctrlz.audit_log WHERE id = "+strconv.FormatInt(id, 10)+";\n"), "sh", s.script(), "psql")
	if err != nil {
		return "", false, fmt.Errorf("backup: the database query failed (%d)", hostops.ExitCode(err))
	}
	h := strings.TrimSpace(string(out))
	if h == "" {
		return "", false, nil
	}
	if !hashHexRe.MatchString(h) {
		return "", false, errors.New("backup: the database answered a hash that is not hex")
	}
	return h, true, nil
}

var hashHexRe = regexp.MustCompile("^[0-9a-f]{64}$")

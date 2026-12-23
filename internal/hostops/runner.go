package hostops

import (
	"context"
	"errors"
	"io"
)

// Runner starts a program of the host and returns what it wrote to standard output. It is the one seam to the system: the real
// one (internal/hostexec) names a closed list of programs, and a test gives a fake that records the calls. A non-zero exit is an
// error that is an *ExitError, and the standard output is still returned with it (`systemctl is-enabled` prints "masked" and exits 1).
type Runner interface {
	Run(ctx context.Context, name string, args ...string) ([]byte, error)
	// RunStdin is Run with a standard input, for a file that is not on disk yet.
	RunStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error)
}

// ExitError is a program that ended with a code other than 0. Its text is the program's name and code only: what it printed can
// hold a value an input gave (a proxy line, an address), and these errors reach a journal and an alert.
type ExitError struct {
	Name string
	Code int
}

func (e *ExitError) Error() string { return e.Name + " ended with code " + itoa(e.Code) }

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

// ExitCode returns the code of an *ExitError, or -1.
func ExitCode(err error) int {
	var ee *ExitError
	if errors.As(err, &ee) {
		return ee.Code
	}
	return -1
}

// FactsOutLimit is the most standard output one database script of the facts of restore 9.7 may return (36 days of audit_log as JSON, the whole recovery_codes,
// webauthn_credentials and users tables). It is the bound of facts.MaxFile, the file that the same facts are pinned in (a test of package restore holds the two
// equal), and far above the 8 MiB that any other program of the host tool may write: at about 3000 users the facts passed 8 MiB, the restore stopped at step 2 and no
// rehearsal could be good.
//
// The limit bounds the output, not the memory behind it (JN2-3). The runner's buffer can grow to about twice the output while it doubles, the script's text is copied
// once more (string(out)), facts.Take scans it into per-line strings and keeps the rows as json.RawMessage, so the peak is about four to five times the facts. At the
// few hundred MiB that facts.MaxFile expects (one to two GiB of peak) this is read while the live stack runs, so a host with little free memory should be checked
// before a restore (step 2) or a rehearsal. Reading the facts through a 0600 file of the ops directory, line by line, is the way to cut this peak; it is not built.
const FactsOutLimit = 1 << 30

// LimitRunner is a Runner that can keep more standard output than its usual cap for one call. The real one (internal/hostexec) is; a fake may be.
type LimitRunner interface {
	Runner
	// RunStdinLimit is RunStdin with limit bytes of output as the most the program may write.
	RunStdinLimit(ctx context.Context, limit int, stdin io.Reader, name string, args ...string) ([]byte, error)
}

// RunStdinFacts is RunStdin for a script that returns the facts: with FactsOutLimit when the runner can, and with its own cap when it cannot (a fake that returns
// what it is given has no cap).
func RunStdinFacts(ctx context.Context, r Runner, stdin io.Reader, name string, args ...string) ([]byte, error) {
	if lr, ok := r.(LimitRunner); ok {
		return lr.RunStdinLimit(ctx, FactsOutLimit, stdin, name, args...)
	}
	return r.RunStdin(ctx, stdin, name, args...)
}

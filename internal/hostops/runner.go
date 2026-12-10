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

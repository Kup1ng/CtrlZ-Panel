package rehearse

import (
	"fmt"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// Failure is why a check did not hold, in words that are safe to keep and to show: the step of the check and where it stopped (tables of ctrlz,
// or a mark of a script). The record and the terminal carry Step and At and never the text of Err: an error of a check may hold what a program
// printed, and a row is never to leave the database.
type Failure struct {
	Step string
	At   []string
	Err  error
}

func (f *Failure) Error() string { return f.Err.Error() }
func (f *Failure) Unwrap() error { return f.Err }

// failedAt is the Failure of a step that ran a script: where the script stopped is in its error when it marked its parts.
func failedAt(step string, err error) *Failure {
	f := &Failure{Step: step, Err: err}
	if at := restore.ScriptAt(err); at != "" {
		f.At = []string{at}
	}
	return f
}

// Line is the line of the terminal for one result. A failed check that knows why says so after its status, so that the reader of a log does not
// have only the word "failed".
func (r Result) Line() string {
	s := fmt.Sprintf("check %2d %-24s %s", r.N, r.Name, r.Status)
	if r.Step != "" {
		s += " at step " + r.Step
	}
	if len(r.At) > 0 {
		s += " (" + strings.Join(r.At, ", ") + ")"
	}
	return s
}

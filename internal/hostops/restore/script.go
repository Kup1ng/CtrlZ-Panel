package restore

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
)

// A script that the host sends to psql may mark its parts, so that the error of one that fails can say which part it was. Nothing psql says
// about a failure is carried: a message or a DETAIL of it can hold a whole row (a violated CHECK prints one), so without a mark the operator
// has an exit code and nothing else. A mark is a row that the script prints before the part, of a closed shape.
const markPrefix = "mark|"

// markRe is what a mark may name: a table of ctrlz or a plain word of the code. A line of any other shape is not taken for a mark, so no
// text of a row can reach an error through it.
var markRe = regexp.MustCompile(`^[a-z0-9_]{1,63}$`)

// Mark is the statement that names the part of a script that follows. The names are constants and the table names of the code.
func Mark(at string) string {
	if !markRe.MatchString(at) {
		panic("restore: a mark of a script is not a plain word")
	}
	return "SELECT '" + markPrefix + at + "';\n"
}

// ScriptError is a database script that did not run to its end: psql's exit code and the last mark the script had printed.
type ScriptError struct {
	Database string // "database" (the live one) or "scratch"
	Code     int
	At       string // "" for a script without marks, or one that failed before its first
}

func (e *ScriptError) Error() string {
	s := fmt.Sprintf("the %s script failed (%d)", e.Database, e.Code)
	if e.At != "" {
		s += " at " + e.At
	}
	return s
}

// ScriptAt is where the script behind err stopped, "" when err is of no script or the script marked nothing.
func ScriptAt(err error) string {
	var se *ScriptError
	if errors.As(err, &se) {
		return se.At
	}
	return ""
}

// scriptError is the ScriptError of a psql run that ended with err after it had printed out.
func scriptError(database string, out []byte, err error) error {
	return &ScriptError{Database: database, Code: hostops.ExitCode(err), At: lastMark(out)}
}

// lastMark is the name of the last mark in what a script printed. It reads from the end and copies nothing but the name: the output of a
// facts script can be very large.
func lastMark(out []byte) string {
	var rest []byte
	if i := bytes.LastIndex(out, []byte("\n"+markPrefix)); i >= 0 {
		rest = out[i+1+len(markPrefix):]
	} else if bytes.HasPrefix(out, []byte(markPrefix)) {
		rest = out[len(markPrefix):]
	} else {
		return ""
	}
	if j := bytes.IndexByte(rest, '\n'); j >= 0 {
		rest = rest[:j]
	}
	rest = bytes.TrimSuffix(rest, []byte("\r"))
	if !markRe.Match(rest) {
		return ""
	}
	return string(rest)
}

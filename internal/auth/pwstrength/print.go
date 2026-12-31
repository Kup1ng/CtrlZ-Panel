package pwstrength

import (
	"fmt"
	"io"
	"log/slog"
)

// The working values of a check hold the new password as text: the memo's keys are its plain readings and
// every match carries a piece of one. They live for one Check and nothing prints them today, but one debug
// line or one %v in an error would put a password in a log, so the three types print as a fixed word under
// every verb and in slog, as the other holders of a secret do (p1-auth 8.2). This covers the value and a
// pointer to it, not a field of it handed out on its own.
const workingValue = "pwstrength.workingValue{redacted}"

// Format keeps the plain readings out of fmt.
func (zxMemo) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, workingValue) }

// LogValue is Format for slog.
func (zxMemo) LogValue() slog.Value { return slog.StringValue(workingValue) }

// Format keeps the matched pieces out of fmt.
func (zxVerdict) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, workingValue) }

// LogValue is Format for slog, whose JSON handler marshals the exported fields.
func (zxVerdict) LogValue() slog.Value { return slog.StringValue(workingValue) }

// Format keeps the matched pieces out of fmt.
func (reading) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, workingValue) }

// LogValue is Format for slog.
func (reading) LogValue() slog.Value { return slog.StringValue(workingValue) }

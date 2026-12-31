package hostcli

import (
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminname"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// unit names the one goroutine of the host tool for safego.
type unit string

const unitNamePrompt unit = "install_name_prompt"

// Valid reports membership of the closed set.
func (u unit) Valid() bool { return u == unitNamePrompt }

// The first admin's username at install (p7-admin-ops 10.10.1 item 1). The name is not a secret: it is typed at every sign-in. It
// comes from --admin-username, or, when that is absent or empty, from one line of standard input.

const (
	// maxNameBytes is the longest a name may be in bytes: 64 runes of at most 4 bytes.
	maxNameBytes = 256
	// nameLineBytes are read at most: 256 bytes of name followed by CR and LF are 258, so a name of the longest length typed on a Windows
	// terminal is read whole, and a longer line is never cut to a shorter name the operator did not type.
	nameLineBytes = maxNameBytes + 2
	// maxDiscardBytes bounds how much of an over-long line is thrown away (AVS3-2).
	maxDiscardBytes = 64 << 10
)

const (
	giveNameText = "ctrlz-host install: give --admin-username NAME (the first admin's username, at most 64 characters)"
	badNameText  = "ctrlz-host install: " + usernameRefusal
	// stoppedNameText is a Ctrl-C (or TERM, HUP) before step 1: at the prompt, or right after the echo of the name.
	stoppedNameText = "ctrlz-host install: stopped at the first admin's username; nothing was changed"
)

// adminUsername returns the name step 7 will use, or the exit code of a refusal. A refusal comes before step 1 and the lock, so nothing
// has changed. The name is repeated on the prompt path only: a name typed with a typo or in the wrong keyboard layout would otherwise make
// the only admin under a name nobody knows, and bootstrap then refuses to run again. A name given by the flag is not repeated, because the
// operator has it on their own command line, and the texts of step 7 never print it.
func adminUsername(ctx context.Context, e Env, flagValue string) (string, int) {
	name, prompted := flagValue, false
	if name == "" {
		prompted = true
		fmt.Fprint(e.Stderr, "first admin's username: ")
		line, over, stopped := readNameLineOrStop(ctx, e.Stdin)
		if stopped {
			fmt.Fprintf(e.Stderr, "\n%s\n", stoppedNameText)
			return "", ExitFailed
		}
		// One trailing CR goes, so a line typed on a Windows terminal works; what is still longer than 256 bytes is refused. Outer white
		// space goes too, as the old prompt of ctrlz-admin did; a space inside the name is still refused by Valid.
		line = strings.TrimSuffix(line, "\r")
		if over || len(line) > maxNameBytes {
			fmt.Fprintf(e.Stderr, "\n%s\n", giveNameText)
			return "", ExitUsage
		}
		name = strings.TrimSpace(line)
		if name == "" {
			fmt.Fprintf(e.Stderr, "\n%s\n", giveNameText)
			return "", ExitUsage
		}
	}
	if !adminname.Valid(name) {
		if prompted {
			fmt.Fprintln(e.Stderr)
		}
		fmt.Fprintln(e.Stderr, badNameText)
		return "", ExitUsage
	}
	if prompted {
		// Safe on a terminal because Valid refuses every rune of \p{C}, which holds the controls and the format characters (the bidi
		// overrides among them).
		fmt.Fprintf(e.Stderr, "first admin's username: %s (use it to sign in; stop now with Ctrl-C if it is wrong)\n", name)
		// The line above offers a Ctrl-C: one that has already arrived must not lead on into step 1.
		if ctx.Err() != nil {
			fmt.Fprintln(e.Stderr, stoppedNameText)
			return "", ExitFailed
		}
	}
	return name, ExitOK
}

// readNameLineOrStop is readNameLine that also ends when the run is stopped. cmd/ctrlz-host turns INT into the cancel of ctx (and keeps
// every later INT), while the Read of a terminal goes on waiting: without this, Ctrl-C at the prompt does nothing, and a name typed
// after it would be taken. The reading goroutine stays blocked, which is harmless because the process ends right after.
func readNameLineOrStop(ctx context.Context, r io.Reader) (line string, over, stopped bool) {
	type read struct {
		line string
		over bool
	}
	done := make(chan read, 1)
	// No logger: the host tool writes to a terminal and has none. A kept panic closes the channel, and the empty line is refused.
	safego.Go(nil, unitNamePrompt, func() {
		defer close(done)
		l, o := readNameLine(r)
		done <- read{l, o}
	})
	select {
	case <-ctx.Done():
	case got := <-done:
		// Both can be ready at once (Ctrl-C and then Enter): the stop wins.
		if ctx.Err() == nil {
			return got.line, got.over, false
		}
	}
	return "", false, true
}

// readNameLine reads one line, through a limit of nameLineBytes that counts the LF. The line is what comes before the first LF, or
// everything read when the input ends first, so `printf NAME |` works as well as `printf '%s\n' NAME |`. When the limit is reached with
// no LF the line is over-long: the rest of it up to the next LF (or the end of input, or maxDiscardBytes) is read and thrown away, so the
// tail of a long paste is not left in the terminal for the operator's shell to run as a command line (AVS3-2). Bytes are read one at a
// time and no further than the first LF, so nothing after the line is consumed.
func readNameLine(r io.Reader) (line string, over bool) {
	var b strings.Builder
	one := make([]byte, 1)
	for n := 0; n < nameLineBytes; n++ {
		got, err := r.Read(one)
		if got == 1 {
			if one[0] == '\n' {
				return b.String(), false
			}
			b.WriteByte(one[0])
		}
		if err != nil {
			return b.String(), false
		}
		if got == 0 {
			n-- // a reader may return 0, nil; it must not use up the limit
		}
	}
	for n := 0; n < maxDiscardBytes; n++ {
		got, err := r.Read(one)
		if (got == 1 && one[0] == '\n') || err != nil {
			break
		}
	}
	return b.String(), true
}

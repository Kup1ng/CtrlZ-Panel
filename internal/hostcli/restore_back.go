package hostcli

import (
	"errors"
	"fmt"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// sayRestoreStopped prints the ways on after a run of `restore full` that failed. Where the database refused the replay, running it again
// does nothing new and no fact may be left out, so the two ways are named: a tool that handles the rule, or the data of before the restore.
func sayRestoreStopped(e Env, ops string, runErr error) {
	st, lerr := restore.Load(restore.Path(ops))
	why := ""
	if lerr == nil {
		why = restore.PutBackRefusal(st)
	}
	// The data has moved and can go back: the plain `abort` is refused from here on.
	back := lerr == nil && why == "" && st.PreRestore != ""
	if lerr == nil && st.PutBack != "" {
		fmt.Fprintln(e.Stderr, "this restore is being undone: finish that with `restore abort --put-data-back`")
		return
	}
	var refused *facts.Refused
	if !errors.As(runErr, &refused) {
		undo := ", or `restore abort` before the data moved"
		switch {
		case back:
			undo = ", or undo it with `restore abort --put-data-back`"
		case lerr == nil && (st.Step >= 3 || st.PreRestore != ""):
			undo = ""
		}
		fmt.Fprintln(e.Stderr, "the restore is recorded: fix the cause and run `restore full --resume`"+undo)
		return
	}
	fmt.Fprintln(e.Stderr, "`restore full --resume` gets the same answer from this ctrlz-host. No fact is ever left out: each one ends, holds or removes something,")
	fmt.Fprintln(e.Stderr, "and a restore without it would bring that back. Report the table and the rule above.")
	switch {
	case back:
		fmt.Fprintln(e.Stderr, "`restore abort --put-data-back` undoes this restore: the data of before it goes back and the services start.")
		fmt.Fprintln(e.Stderr, "Restore again with a ctrlz-host that handles the rule.")
	case lerr == nil && st.PreRestore != "":
		fmt.Fprintf(e.Stderr, "the data cannot be put back by the tool here: %s. It is kept at %s.\n", why, st.PreRestore)
		fmt.Fprintln(e.Stderr, "Leave the restore open and finish it with `restore full --resume` from a ctrlz-host that handles the rule.")
	default:
		fmt.Fprintln(e.Stderr, "finish it with `restore full --resume` from a ctrlz-host that handles the rule.")
	}
}

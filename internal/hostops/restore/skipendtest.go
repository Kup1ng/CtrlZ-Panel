package restore

import (
	"errors"
	"fmt"
	"strings"
)

// skippableEndTestChecks (a function, not a package-level slice) are the checks of the end test (hostops.CheckServices) that a freshly restored server can fail for a reason outside the restore: the
// HTTPS probe of the panel and admin hosts (DNS or a certificate that is not in place yet), the compiler's lease and the hub pin. `services` and `ready` are not
// here: a stack whose containers or readiness do not pass is down, and closing the restore over it would hide the one thing the test is for.
func skippableEndTestChecks() []string { return []string{"https", "compiler", "hub"} }

// skippableEndTest says every check that failed is one that --skip-end-test may pass over, and that at least one is named: an error that carried no check
// (a cancelled context, a seam that failed) is never skipped.
func skippableEndTest(failed []string) bool {
	if len(failed) == 0 {
		return false
	}
	for _, f := range failed {
		ok := false
		for _, s := range skippableEndTestChecks() {
			ok = ok || f == s
		}
		if !ok {
			return false
		}
	}
	return true
}

// SkipEndTest is `restore full --resume --skip-end-test REASON` (JOIN-R2-2): the way out of an end test of step 10 that fails for a reason outside the restore.
// Without it a restore whose stack runs but whose HTTPS probe or hub pin does not pass stays open, and an open restore pauses every guarded command (backup runs,
// upgrade, the minute run), with `restore abort` refused since the data moved. The flag is judged by what the last try recorded: it is refused until the end test
// has failed, and when `services` or `ready` is among the failed checks. The test still runs on the resume, and the restore closes only when what fails is on
// the list. restore.json keeps the reason and the names of the checks, and the ops_runs row of the restore says `end_test_skipped`.
func SkipEndTest(path, reason string) error {
	st, err := Load(path)
	if err != nil {
		return err
	}
	if st.Step >= 10 || st.FinishedAt != "" {
		return errors.New("restore: step 10 is done; there is no end test left to skip")
	}
	if strings.TrimSpace(reason) == "" {
		return errors.New("restore: --skip-end-test needs a reason")
	}
	if len(st.EndTestFailed) == 0 {
		return errors.New("restore: the end test has not failed (run `restore full --resume` and read what fails first), so there is nothing to skip")
	}
	if !skippableEndTest(st.EndTestFailed) {
		return fmt.Errorf("restore: the end test failed at %s, and only %s may be skipped: the stack is not up, so fix it and resume", strings.Join(st.EndTestFailed, ", "), strings.Join(skippableEndTestChecks(), ", "))
	}
	var flags []string
	for _, f := range st.Flags {
		if name, _, _ := strings.Cut(f, ":"); name != "skip-end-test" {
			flags = append(flags, f)
		}
	}
	st.Flags = append(flags, "skip-end-test:"+reason)
	return Save(path, st)
}

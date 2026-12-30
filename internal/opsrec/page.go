package opsrec

// The page of 9.11 folds the alerts of the table of 9.5 into the six problems its contract names. It is in this package so the worker's
// watch, which raises the alerts, and the page, which shows them, cannot read one status row two ways.

// Problem is a problem of BackupView.problems.
type Problem string

// The problems of the contract (api/admin-openapi.yaml BackupView).
const (
	ProblemLate             Problem = "late"
	ProblemGap              Problem = "gap"
	ProblemFailed           Problem = "failed"
	ProblemNoRecipient      Problem = "no_recipient"
	ProblemNoOffSite        Problem = "no_off_site"
	ProblemAuditChainBroken Problem = "audit_chain_broken"
	ProblemReadingFailed    Problem = "reading_failed"
)

// worst is the order of "the worst of problems": a broken audit chain outranks a failed backup, a gap and a missing recipient, which
// outrank lateness, and a missing off-site copy is the mildest.
func worst() []Problem {
	return []Problem{ProblemReadingFailed, ProblemAuditChainBroken, ProblemFailed, ProblemGap, ProblemNoRecipient, ProblemLate, ProblemNoOffSite}
}

// ProblemOf maps an alert to the page's problem, or false for an alert the page does not show as a problem (a recipient file that
// changed is an event of the log, the old data volume and a failed upgrade belong to other pages).
func ProblemOf(k AlertKind) (Problem, bool) {
	switch k {
	case AlertStatusStale, AlertWALLate, AlertBaseLate, AlertClickHouseLate, AlertRehearsalLate:
		return ProblemLate, true
	case AlertGap:
		return ProblemGap, true
	case AlertVerifyFailed, AlertDisk:
		return ProblemFailed, true
	case AlertNoRecipient:
		return ProblemNoRecipient, true
	case AlertNoOffsite, AlertOffsiteLate:
		return ProblemNoOffSite, true
	case AlertAuditChainBroken:
		return ProblemAuditChainBroken, true
	}
	return "", false
}

// Problems folds a set of alerts into the page's problems, each once, worst first.
func Problems(alerts []AlertKind) []Problem {
	have := map[Problem]bool{}
	for _, a := range alerts {
		if p, ok := ProblemOf(a); ok {
			have[p] = true
		}
	}
	var out []Problem
	for _, p := range worst() {
		if have[p] {
			out = append(out, p)
		}
	}
	return out
}

// PageState is the page's single chip: the worst problem, or never_run when the host has not written a status row, or ok.
func PageState(problems []Problem, haveStatus bool) string {
	if len(problems) > 0 {
		return string(problems[0])
	}
	if !haveStatus {
		return "never_run"
	}
	return "ok"
}

// PageCommands are the host commands the page shows for copying (9.11). A restore is one of them, as the contract says.
func PageCommands() []string {
	return []string{
		"sudo ctrlz backup status",
		"sudo ctrlz backup verify",
		"sudo ctrlz backup run base",
		"sudo ctrlz backup run clickhouse",
		"sudo ctrlz backup recipients FILE",
		"sudo ctrlz restore full --to TIME",
	}
}

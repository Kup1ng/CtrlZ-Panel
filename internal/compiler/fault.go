package compiler

import (
	"sort"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// ProfileReason is why one profile did not compile: the closed word the notice on the profile and the operator's alert are made
// of. The database holds the same list in the CHECK of profile_compile_problems, and the API's schema in its enum.
type ProfileReason string

// The reasons. A reason names the part of the profile a person would look at.
const (
	ProfileWildcardSuffix ProfileReason = "wildcard_suffix" // more switched-on wildcard rules on one suffix than a blob holds
	ProfileRule           ProfileReason = "rule"            // a rule, or the folder it is in
	ProfileTarget         ProfileReason = "target"          // a Redirect target of a rule, a folder or the Default Rule
	ProfileService        ProfileReason = "service"         // a service setting
	ProfileFilter         ProfileReason = "filter"          // a filter or its mode
	ProfileOptions        ProfileReason = "options"         // the options
	ProfileInternal       ProfileReason = "internal"        // anything else: a defect of ours, and no setting to change
)

// Valid reports membership.
func (r ProfileReason) Valid() bool {
	switch r {
	case ProfileWildcardSuffix, ProfileRule, ProfileTarget, ProfileService, ProfileFilter, ProfileOptions, ProfileInternal:
		return true
	}
	return false
}

// String is the text of the reason.
func (r ProfileReason) String() string { return string(r) }

// CompileError is ErrProfile with the reason a person can act on.
//
// Suffix is a name out of the tenant's own rules, set for ProfileWildcardSuffix only. It goes to the tenant's own notice and
// nowhere else: it is in no error text, no log line and no alert.
type CompileError struct {
	Reason ProfileReason
	Suffix string
}

func (e *CompileError) Error() string { return ErrProfile.Error() + ": " + string(e.Reason) }

// Unwrap keeps errors.Is(err, ErrProfile) true.
func (e *CompileError) Unwrap() error { return ErrProfile }

func fail(r ProfileReason) error { return &CompileError{Reason: r} }

// ProfileFault is one profile of a tenant that did not compile in a pass. The tenant's other profiles did.
type ProfileFault struct {
	Profile uuid.UUID
	Reason  ProfileReason
	Suffix  string
}

// problemDiff is what a pass has to write so that the stored problems of a tenant are the faults it found: the ones that are new
// or say something else now, and the profiles that are stored and compiled this time (or are used by nothing any more). What
// already says the same is left alone, so the retries of a tenant that stays broken write nothing.
func problemDiff(stored []store.ProfileProblem, failed []ProfileFault) (put []ProfileFault, drop []uuid.UUID) {
	have := make(map[uuid.UUID]store.ProfileProblem, len(stored))
	for _, s := range stored {
		have[s.ProfileID] = s
	}
	for _, f := range failed {
		s, ok := have[f.Profile]
		delete(have, f.Profile)
		if !ok || s.Reason != string(f.Reason) || s.Suffix != f.Suffix {
			put = append(put, f)
		}
	}
	for id := range have {
		drop = append(drop, id)
	}
	// One order, so two writers take the rows' locks the same way and a test can name what it expects.
	sort.Slice(put, func(i, j int) bool { return put[i].Profile.String() < put[j].Profile.String() })
	sort.Slice(drop, func(i, j int) bool { return drop[i].String() < drop[j].String() })
	return put, drop
}

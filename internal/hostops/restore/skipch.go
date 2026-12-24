package restore

import (
	"errors"
	"strings"
)

// SkipClickHouse is `restore full --resume --skip-clickhouse REASON` (C1R-SEC-r2-1, R2-6): a step 9 that cannot finish (a set whose tables differ from the
// release's, a ClickHouse that does not answer) would otherwise hold the restore open for ever, with the services stopped and no way out but `restore abort`,
// which is refused once the data moved. The flag turns the restore into one without `--clickhouse`: the set is not restored and analytics keeps what the
// server holds. restore.json records the reason, so the choice is in the file that the next reader of the restore sees, and the system.restore row says so.
// It is refused before step 9 has run to its end, and for a restore that did not ask for ClickHouse, which has nothing to skip.
//
// partial is true when the swap had begun (State.CHSwapBegun): some live tables were truncated and attached from the set and others are empty or old. The
// set then stays chosen, so the purge cutoff still reaches back to its time and an erasure masked between the set and the base is reopened (a cutoff by the
// base alone would leave the erased tenant's rows in the tables that did attach, for good: C1R-SEC-r3-2), and the caller must tell the operator that
// analytics is part restored (R3-7).
func SkipClickHouse(path, reason string) (partial bool, err error) {
	st, err := Load(path)
	if err != nil {
		return false, err
	}
	if st.Step >= 9 {
		return false, errors.New("restore: step 9 is done; there is no ClickHouse step left to skip")
	}
	if !hasFlag(st.Flags, "clickhouse") {
		return false, errors.New("restore: this restore did not ask for ClickHouse, so there is nothing to skip")
	}
	if strings.TrimSpace(reason) == "" {
		return false, errors.New("restore: --skip-clickhouse needs a reason")
	}
	var flags []string
	for _, f := range st.Flags {
		if name, _, _ := strings.Cut(f, ":"); name != "clickhouse" {
			flags = append(flags, f)
		}
	}
	st.Flags = append(flags, "skip-clickhouse:"+reason)
	if !st.CHSwapBegun {
		st.CHLine = 0
	}
	return st.CHSwapBegun, Save(path, st)
}

// catalogFlags is what the signed restore line of step 10 holds of State.Flags: the flag names, without the reason that `stale-facts:REASON`,
// `closing-only:REASON`, `undelete:REASON` and `skip-clickhouse:REASON` carry. The line's validator accepts only `^[a-z-]{1,24}$`, so a flag with its
// reason made step 10 fail before StartServices and left the services stopped for good (R3-2, C1R-SEC-r3-1). The reasons stay in restore.json
// and in the system.restore row, which is where 9.7 puts them. A name is written once, in the order the flags were given.
func catalogFlags(flags []string) []string {
	var out []string
	seen := map[string]bool{}
	for _, f := range flags {
		name, _, _ := strings.Cut(f, ":")
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

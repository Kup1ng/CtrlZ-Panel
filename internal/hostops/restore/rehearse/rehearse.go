// Package rehearse is the rehearsal of p7-admin-ops 9.10: a restore of the repository into a database that is thrown away, judged by ten
// checks, and a record that says which of them held. It exists so that "the backups restore" is a thing that was seen, on a date, and not a
// belief; `RehearsalDueAt` moves only when this record is good, so a check that is not built can never make the clock believe in a rehearsal
// that did not happen.
package rehearse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// Status of one check. The words are closed because they go into ops_runs.detail, which holds numbers, flags and plain words.
type Status string

const (
	StatusOK       Status = "ok"
	StatusFailed   Status = "failed"
	StatusNotBuilt Status = "not_built" // the check has no code yet: the run is never good
	StatusPartial  Status = "partial"   // part of the check ran and held; the rest has no code yet: never good either
	StatusSkipped  Status = "skipped"   // a check it depends on failed
)

// ErrNotBuilt and ErrPartial are what a Rig answers for a check that has no code, or only a part of it.
var (
	ErrNotBuilt = errors.New("rehearse: this check is not built")
	ErrPartial  = errors.New("rehearse: only a part of this check is built")
)

// Reason codes of a partial check (JN1-3): a closed set of words, kept in the run's report for the operator's closing lines and never in the record file.
// The record holds statuses, numbers and, for a failed check, the step and place of its Failure.
const (
	WhyNoSource = "no_source" // the rig has no source of facts
	WhyNoRows   = "no_rows"   // the facts hold no audit row to judge by
	WhyOlder    = "older"     // the target is older than the facts
	WhyCut      = "cut"       // the target is on a branch that a later restore cut away
	WhyCHDedup  = "ch_dedup"  // check 7: the newest ClickHouse set was written with file deduplication, so its count files do not prove the rows (JN3-1)
)

// partialErr is an ErrPartial that carries its reason code.
type partialErr struct{ code, text string }

func partial(code, text string) error { return &partialErr{code: code, text: text} }

// Partial is partial for a caller outside the package, whose check is wired through RealRig.Checks (check 7 of hostcli).
func Partial(code, text string) error { return partial(code, text) }

func (e *partialErr) Error() string        { return ErrPartial.Error() + ": " + e.text }
func (e *partialErr) Is(target error) bool { return target == ErrPartial }

// Reason is the code of a partial answer, "" when the error carries none.
func Reason(err error) string {
	var pe *partialErr
	if errors.As(err, &pe) {
		return pe.code
	}
	return ""
}

// Name is the name of check n of the ten of 9.10, "" for a number that is no check.
func Name(n int) string {
	names := [11]string{"", "chain_and_objects", "recovery_and_promotion", "migrate_and_reach", "amcheck_and_counts", "audit_heads", "secrets_open",
		"clickhouse_restore", "tenant_restore", "log_restart", "summary"}
	if n < 0 || n >= len(names) {
		return ""
	}
	return names[n]
}

// Rig is the machine side of a rehearsal. Check runs check n and returns the numbers it measured (counts and sizes, never a value of a
// row); Cleanup removes every volume, container and plain file the rehearsal made, and runs on every way out.
type Rig interface {
	Check(ctx context.Context, n int) (map[string]int, error)
	Cleanup(ctx context.Context) error
}

// needs says which checks a later one cannot run without (9.13 item 17): the recovery (2) is what 3 to 9 look at, and the chain (1) is what everything
// trusts. Checks 8 and 9 also need 3 (the migrated schema they run against) and 9 also needs the first half of 5 (the recovered chain holds). Check 10 is the
// summary and always runs.
func needs(n int) []int {
	switch {
	case n == 2:
		return []int{1}
	case n == 8:
		return []int{2, 3}
	case n == 9:
		return []int{2, 3, 5}
	case n >= 3 && n <= 7:
		return []int{2}
	}
	return nil
}

// satisfied reports whether every dependency of check n held. Check 9 accepts a partial 5: partial is only answered after the first half (the heads of the
// recovered chain) held and the second half (the replay of the live facts) had no live server to read from. The log restart and its decode need nothing
// from the live facts (the floor then comes from the catalog and the restored log, facts.FloorOf), so a bare machine still exercises them (J4, JOIN-R2-1).
// The record stays not good, because 5 itself is not ok.
func satisfied(n int, status map[int]Status) bool {
	for _, d := range needs(n) {
		if status[d] == StatusOK || (n == 9 && d == 5 && status[d] == StatusPartial) {
			continue
		}
		return false
	}
	return true
}

// Result is one line of the record.
type Result struct {
	N       int            `json:"n"`
	Name    string         `json:"name"`
	Status  Status         `json:"status"`
	Seconds int            `json:"seconds"`
	Facts   map[string]int `json:"facts,omitempty"`
	// Step and At say where a failed check stopped (Failure): words of the code and names of tables, never a value of a row. Every other status
	// has neither, so a good record has neither.
	Step string   `json:"step,omitempty"`
	At   []string `json:"at,omitempty"`
}

// Report is the record of one run. Nothing in it is a secret: statuses, counts, sizes and, for a failed check, words of the code and names of tables.
type Report struct {
	V        int      `json:"v"`
	Started  string   `json:"started"`
	Finished string   `json:"finished"`
	Release  string   `json:"release"`
	Target   string   `json:"target,omitempty"`
	Results  []Result `json:"checks"`
	// Why holds the reason code (Why* constants) of a partial check by its number. It is for the closing lines of the command and is not in the record.
	Why map[int]string `json:"-"`
	// Good is true only when all ten checks are ok.
	Good bool `json:"good"`
	// SHA256 and File are set by Run once the record is written; they are not part of the file they describe.
	SHA256 string `json:"-"`
	File   string `json:"-"`
}

// Config is one rehearsal.
type Config struct {
	Rig Rig
	// Ops is /var/lib/ctrlz-ops: the record is a file in its rehearsals directory.
	Ops     string
	Now     func() time.Time
	Release string
	// Target is the second that was restored ("" when the window's end was used).
	Target time.Time
	// Sizes are measured by the caller before the run (the base object, the plain size) and become part of check 10.
	Sizes map[string]int
}

// CleanupError says the rig's final clean-up failed, so the rig may still be there. A caller that holds the only copy of the script that can take the rig
// down (the staged release of a rehearsal) tells this from a failed check with errors.As, and keeps that copy (JN6-1).
type CleanupError struct{ Err error }

func (c *CleanupError) Error() string { return c.Err.Error() }
func (c *CleanupError) Unwrap() error { return c.Err }

// Run runs the ten checks in order and writes the record. It returns the report and a non-nil error unless every check is ok, so a caller
// that records the run as an ops_runs row marks it failed. The rig is cleaned up on every way out, a cancelled context included.
func Run(ctx context.Context, c Config) (Report, error) {
	rep := Report{V: 1, Release: c.Release, Started: stamp(c.Now())}
	if !c.Target.IsZero() {
		rep.Target = stamp(c.Target)
	}
	started := c.Now()
	status := map[int]Status{}
	var cleanupErr error
	func() {
		defer func() { cleanupErr = c.Rig.Cleanup(context.WithoutCancel(ctx)) }()
		for n := 1; n <= 10; n++ {
			r := Result{N: n, Name: Name(n)}
			t0 := c.Now()
			switch {
			case n == 10:
				r.Status, r.Facts = StatusOK, c.summary(started)
			case !satisfied(n, status):
				r.Status = StatusSkipped
			case ctx.Err() != nil:
				r.Status = StatusSkipped
			default:
				facts, err := c.Rig.Check(ctx, n)
				if w := Reason(err); w != "" {
					if rep.Why == nil {
						rep.Why = map[int]string{}
					}
					rep.Why[n] = w
				}
				r.Facts = facts
				switch {
				case err == nil:
					r.Status = StatusOK
				case errors.Is(err, ErrNotBuilt):
					r.Status = StatusNotBuilt
				case errors.Is(err, ErrPartial):
					r.Status = StatusPartial
				default:
					r.Status = StatusFailed
					var why *Failure
					if errors.As(err, &why) {
						r.Step, r.At = why.Step, why.At
					}
				}
			}
			r.Seconds = int(c.Now().Sub(t0) / time.Second)
			status[n] = r.Status
			rep.Results = append(rep.Results, r)
		}
	}()
	rep.Finished = stamp(c.Now())
	rep.Good = cleanupErr == nil
	for _, r := range rep.Results {
		if r.Status != StatusOK {
			rep.Good = false
		}
	}
	var cleanup error
	if cleanupErr != nil {
		cleanup = &CleanupError{Err: cleanupErr}
	}
	if err := write(c, &rep); err != nil {
		return rep, errors.Join(err, cleanup)
	}
	var bad []int
	for _, r := range rep.Results {
		if r.Status != StatusOK {
			bad = append(bad, r.N)
		}
	}
	switch {
	case cleanup != nil:
		return rep, fmt.Errorf("rehearsal: the clean-up failed: %w", cleanup)
	case len(bad) > 0:
		return rep, fmt.Errorf("rehearsal: checks %v did not hold or are not built", bad)
	}
	return rep, nil
}

// summary is check 10: how long the run took, the sizes the caller measured, and nothing that is a row.
func (c Config) summary(started time.Time) map[string]int {
	out := map[string]int{"duration_seconds": int(c.Now().Sub(started) / time.Second)}
	for k, v := range c.Sizes {
		out[k] = v
	}
	return out
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05Z") }

// write stores the record in Ops/rehearsals, 0600, by a temporary name and a rename, so a reader never sees half of one. The file name is the
// start time, so a second run in the same second is a second file and not an overwrite.
func write(c Config, rep *Report) error {
	dir := filepath.Join(c.Ops, "rehearsals")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		return err
	}
	b = append(b, '\n')
	sum := sha256.Sum256(b)
	rep.SHA256 = hex.EncodeToString(sum[:])
	base := "rehearsal-" + c.Now().UTC().Format("20060102T150405Z")
	var final string
	for i := 0; ; i++ {
		name := base + ".json"
		if i > 0 {
			name = fmt.Sprintf("%s-%d.json", base, i+1)
		}
		final = filepath.Join(dir, name)
		f, err := os.OpenFile(final, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		_, werr := f.Write(b)
		if cerr := f.Close(); werr == nil {
			werr = cerr
		}
		if werr != nil {
			_ = os.Remove(final)
			return werr
		}
		break
	}
	rep.File = final
	return nil
}

// Detail is the part of the record that goes into ops_runs.detail: one word a check, the length, and the hash of the file.
func (r Report) Detail() map[string]any {
	d := map[string]any{"good": r.Good, "sha256": r.SHA256}
	for _, res := range r.Results {
		d[fmt.Sprintf("check_%d", res.N)] = string(res.Status)
	}
	t0, e0 := time.Parse("2006-01-02T15:04:05Z", r.Started)
	t1, e1 := time.Parse("2006-01-02T15:04:05Z", r.Finished)
	if e0 == nil && e1 == nil {
		d["seconds"] = int(t1.Sub(t0) / time.Second)
	}
	return d
}

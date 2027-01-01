package facts

import (
	"context"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// replayFS holds replay.sql, the rules of the table of 9.7, and ends.sql, the part of them that a restore with no facts
// runs too, with endsphone.sql that it alone runs; all three are constants baked in at build time.
//
//go:embed ends.sql endsphone.sql replay.sql
var replayFS embed.FS

// ReplaySQL returns the text of the replay, ends.sql and then replay.sql, for the script and for the structural tests that read it (X8 pins
// its rules against restore.yaml). The files are part of the binary, so a read that fails is a build that is wrong, and the text is then
// empty, which every caller refuses.
func ReplaySQL() string {
	ends, err := replayFS.ReadFile("ends.sql")
	if err != nil {
		return ""
	}
	b, err := replayFS.ReadFile("replay.sql")
	if err != nil {
		return ""
	}
	return string(ends) + "\n" + string(b)
}

// Options are the flags and the typed answers of a restore (9.6, 9.7).
type Options struct {
	// ClosingOnly is `--closing-only`: what ended or narrowed something after the point holds, what opened something does not come back.
	ClosingOnly bool
	// Undelete is `--undelete`: Endpoints, authorized addresses and DDNS hosts that the facts do not have stay as restored.
	Undelete bool
	// Stale is `--stale-facts`: every active claim is released as well, because the address may be another network's now.
	Stale bool
	// MachinesAnswer and DomainAnswer are the typed `facts` or `restored` of a closing-only run; "" means none was given yet, which
	// leaves the restored values and prints the differences.
	// DryRun ends the transaction in a rollback: the report is read, nothing is kept.
	DryRun         bool
	MachinesAnswer string
	DomainAnswer   string
}

func b01(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// answer values are one of three words; anything else is refused before it reaches a statement.
func answerOK(s string) bool { return s == "" || s == "facts" || s == "restored" }

// BuildReplay makes the whole script: the transaction, the facts as one dollar-quoted literal, the flags, replay.sql, the report and the
// commit.
func BuildReplay(f *Facts, o Options) (string, error) {
	setup, err := buildSetup(f, o)
	if err != nil {
		return "", err
	}
	end := "COMMIT;\n"
	if o.DryRun {
		end = "ROLLBACK;\n"
	}
	return setup + ReplaySQL() + "\n" + reportSQL + end, nil
}

// factsChunkRows and factsChunkBytes bound one literal of the facts. PostgreSQL refuses a jsonb array whose elements are over 256 MiB, and
// the rows of some tables grow with what nodes report (clients), so the facts go in as many statements of one transaction. A single row
// larger than the bytes goes alone.
const (
	factsChunkRows  = 5000
	factsChunkBytes = 8 << 20
)

// buildSetup opens the transaction and makes what replay.sql reads. The only text from outside that reaches a script is the facts' JSON,
// here, inside literals whose closing tag is proved absent from each.
func buildSetup(f *Facts, o Options) (string, error) {
	if !answerOK(o.MachinesAnswer) || !answerOK(o.DomainAnswer) {
		return "", errors.New("facts: an answer is `facts` or `restored`")
	}
	type item struct {
		T string          `json:"t"`
		R json.RawMessage `json:"r"`
	}
	if ReplaySQL() == "" {
		return "", errors.New("facts: replay.sql is not in the binary")
	}
	var b strings.Builder
	b.WriteString("BEGIN;\n")
	// The role's own limits (a timeout for a service role's transaction) do not apply to a restore, which is one long superuser transaction.
	b.WriteString("SET LOCAL lock_timeout = '60s';\nSET LOCAL statement_timeout = 0;\nSET LOCAL transaction_timeout = 0;\nSET LOCAL idle_in_transaction_session_timeout = 0;\n")
	b.WriteString("CREATE TEMP TABLE facts (t text NOT NULL, r jsonb NOT NULL) ON COMMIT DROP;\n")
	var items []item
	size := 0
	flush := func() error {
		if len(items) == 0 {
			return nil
		}
		payload, err := json.Marshal(items)
		if err != nil {
			return err
		}
		tag, err := freeTag(string(payload))
		if err != nil {
			return err
		}
		b.WriteString("INSERT INTO facts SELECT x->>'t', x->'r' FROM jsonb_array_elements(" + tag)
		b.Write(payload)
		b.WriteString(tag + "::jsonb) x;\n")
		items, size = items[:0], 0
		return nil
	}
	// The order of Sources() and of the reader is kept over the statements: replay.sql writes rows in the order they were read.
	for _, s := range Sources() {
		for _, r := range f.Rows[s.Name] {
			if len(items) > 0 && (len(items) >= factsChunkRows || size+len(r) > factsChunkBytes) {
				if err := flush(); err != nil {
					return "", err
				}
			}
			items = append(items, item{s.Name, r})
			size += len(r)
		}
	}
	if err := flush(); err != nil {
		return "", err
	}
	b.WriteString("CREATE TEMP TABLE p (k text PRIMARY KEY, v text NOT NULL) ON COMMIT DROP;\n")
	b.WriteString("INSERT INTO p VALUES ('closing_only', '" + b01(o.ClosingOnly) + "'), ('undelete', '" + b01(o.Undelete) + "'), ('stale', '" + b01(o.Stale) +
		"'), ('machines_answer', '" + o.MachinesAnswer + "'), ('domain_answer', '" + o.DomainAnswer + "');\n")
	b.WriteString("CREATE TEMP TABLE rep (rule text NOT NULL, n bigint NOT NULL, why text NOT NULL) ON COMMIT DROP;\n")
	b.WriteString("CREATE TEMP TABLE rotate (tenant_id uuid NOT NULL, id uuid NOT NULL) ON COMMIT DROP;\n")
	return b.String(), nil
}

// reportSQL is what the replay prints, one line a row, before the commit (the temporary tables go with it).
const reportSQL = `SELECT 'rep|' || rule || '|' || n || '|' || why FROM rep ORDER BY rule;
SELECT 'rotate|' || tenant_id || '|' || id FROM rotate ORDER BY 1;
SELECT 'phone|' || tenant_id || '|' || left(phone_e164, 4) || '...' || right(phone_e164, 2) FROM ctrlz.restore_phones ORDER BY 1;
SELECT 'diff|node|' || id || '|' || coalesce(rstatus, 'absent') || '|' || coalesce(fstatus, 'absent') FROM m_diff ORDER BY 1;
SELECT 'diff|domain|zone' FROM dom_diff;
SELECT 'head|' || id || '|' || encode(entry_hash, 'hex') FROM ctrlz.audit_log ORDER BY id DESC LIMIT 1;
`

// freeTag picks a dollar-quote tag that the payload does not contain, so no data can end the literal and become a statement.
func freeTag(payload string) (string, error) {
	for i := 0; i < 16; i++ {
		var r [8]byte
		if _, err := rand.Read(r[:]); err != nil {
			return "", err
		}
		tag := "$f" + hex.EncodeToString(r[:]) + "$"
		if !strings.Contains(payload, tag) {
			return tag, nil
		}
	}
	return "", errors.New("facts: no free quote tag")
}

// Report is what the replay printed.
type Report struct {
	Counts   []Count
	Rotate   []Endpoint
	Phones   []string // "TENANT masked"
	Diffs    []string
	HeadID   int64
	HeadHash string
}

// Count is one rule's number of rows and its note.
type Count struct {
	Rule string
	N    int64
	Why  string
}

// Endpoint names an Endpoint the replay gave a random identity.
type Endpoint struct{ Tenant, ID string }

// ParseReport reads the lines the replay printed; command tags and anything else are ignored.
func ParseReport(out string) (Report, error) {
	var r Report
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimRight(line, "\r")
		parts := strings.Split(line, "|")
		switch parts[0] {
		case "rep":
			if len(parts) < 3 {
				return r, errors.New("facts: a report line is short")
			}
			n, err := strconv.ParseInt(parts[2], 10, 64)
			if err != nil {
				return r, errors.New("facts: a report count is not a number")
			}
			r.Counts = append(r.Counts, Count{Rule: parts[1], N: n, Why: strings.Join(parts[3:], "|")})
		case "rotate":
			if len(parts) == 3 {
				r.Rotate = append(r.Rotate, Endpoint{Tenant: parts[1], ID: parts[2]})
			}
		case "phone":
			if len(parts) == 3 {
				r.Phones = append(r.Phones, parts[1]+" "+parts[2])
			}
		case "diff":
			r.Diffs = append(r.Diffs, strings.Join(parts[1:], " "))
		case "head":
			if len(parts) == 3 {
				id, err := strconv.ParseInt(parts[1], 10, 64)
				if err != nil {
					return r, errors.New("facts: the audit head is not a number")
				}
				r.HeadID, r.HeadHash = id, parts[2]
			}
		}
	}
	return r, nil
}

// Replay runs the replay and returns its report. A failure rolls the transaction back (psql stops at the first error and the session
// ends with the transaction open), so the restored database is as it was. The error of a failed replay is a *Refused, by errors.As, when
// the database stopped it at a rule.
func Replay(ctx context.Context, sc Scripter, f *Facts, o Options) (Report, error) {
	script, err := BuildReplay(f, o)
	if err != nil {
		return Report{}, err
	}
	out, err := sc.RunScript(ctx, script)
	if err != nil {
		if why := diagnose(ctx, sc, f, o); why != nil {
			return Report{}, fmt.Errorf("facts: the replay failed and was rolled back: %w: %w", why, err)
		}
		return Report{}, fmt.Errorf("facts: the replay failed and was rolled back: %w", err)
	}
	return ParseReport(out)
}

// SetAuditSequence makes the id sequence of audit_log continue above id, the highest id any catalog line names, so no id is used twice
// (9.7). The number is formatted here from an int64.
func SetAuditSequence(ctx context.Context, sc Scripter, id int64) error {
	if id < 1 {
		return nil
	}
	_, err := sc.RunScript(ctx, "SELECT setval(pg_get_serial_sequence('ctrlz.audit_log', 'id'), greatest("+strconv.FormatInt(id, 10)+", (SELECT coalesce(max(id), 1) FROM ctrlz.audit_log)));\n")
	return err
}

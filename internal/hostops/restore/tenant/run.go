package tenant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// Host is the machine side of a tenant restore: the live database, the scratch recovery of the chosen point, the audit note and the
// rotation. The real one runs verbs of host-backup.sh and host-compose.sh (host.go); a test passes fakes.
type Host interface {
	// Live runs a script in the live database as the superuser and returns what it printed.
	Live(ctx context.Context, script string) (string, error)
	// RecoverScratch restores the chosen point of the catalog into a scratch PostgreSQL container with no network and starts it (9.9). A
	// run that left a scratch behind removes it first.
	RecoverScratch(ctx context.Context) error
	// ScratchRun runs a script in the scratch database as its superuser.
	ScratchRun(ctx context.Context, script string) (string, error)
	// ScratchDump writes the staging schema of the scratch database to a file that only root can read, and returns its path.
	ScratchDump(ctx context.Context) (path string, err error)
	// ScratchStop removes the scratch container, its data directory and the WAL feed.
	ScratchStop(ctx context.Context) error
	// LoadStage loads the dump into the live database and removes the file, whether it loaded or not.
	LoadStage(ctx context.Context, path string) error
	// Note writes `tenant.restore` to the audit chain, through the admin container.
	Note(ctx context.Context, fields map[string]string) error
	// Rotate gives the Endpoints ("TENANT ID") a working identity in the api container and answers the ones it did not reach.
	Rotate(ctx context.Context, items []string, save func(left []string) error) (left []string, err error)
}

// Options are the command line of `restore tenant`.
type Options struct {
	Tenant      uuid.UUID
	Only        []Only
	UndoErasure bool
	// Reason is the closed word of --undo-erasure ("" without the flag); the caller has checked it against the list.
	Reason string
	DryRun bool
	// AcceptNoSignIn lets a gone tenant come back on a panel where no SMS gateway can send, where its users cannot sign in until one is
	// set up (--accept-no-sign-in).
	AcceptNoSignIn bool
	// Ops is /var/lib/ctrlz-ops: tenant-restore.json lives there.
	Ops string
	Out io.Writer
	// Counts, when set, receives the numbers of the copy (what the audit row carries), for the run record the caller writes.
	Counts *Counts
}

// StateName is the file that remembers the Endpoints still to rotate.
const StateName = "tenant-restore.json"

// state is what survives a kill between the copy and the rotation. It is written before the copy: an Endpoint in it that the copy never
// brought back is "missing" to the rotation and is dropped, and one that it did bring back is the one to rotate, so the list is right
// whether or not the commit happened.
type state struct {
	Tenant string   `json:"tenant"`
	Rotate []string `json:"rotate"`
}

func statePath(ops string) string { return filepath.Join(ops, StateName) }

func loadState(ops string) (*state, error) {
	b, err := os.ReadFile(statePath(ops))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var s state
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, errors.New("tenant restore: tenant-restore.json is not readable")
	}
	return &s, nil
}

func saveState(ops string, s state) error {
	b, err := json.Marshal(s)
	if err != nil {
		return err
	}
	tmp := statePath(ops) + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, statePath(ops))
}

func clearState(ops string) error {
	if err := os.Remove(statePath(ops)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

func (o Options) say(format string, a ...any) {
	if o.Out != nil {
		fmt.Fprintf(o.Out, format+"\n", a...)
	}
}

// FinishRotation rotates the Endpoints that an earlier run left (`restore rotate-endpoint`, and the start of the next `restore tenant`).
// It answers how many were left.
// Rotator is the one thing of a Host that finishing a rotation needs.
type Rotator interface {
	Rotate(ctx context.Context, items []string, save func(left []string) error) (left []string, err error)
}

func FinishRotation(ctx context.Context, h Rotator, ops string, out io.Writer) (int, error) {
	if out == nil {
		out = io.Discard
	}
	s, err := loadState(ops)
	if err != nil || s == nil {
		return 0, err
	}
	if len(s.Rotate) == 0 {
		return 0, clearState(ops)
	}
	total := len(s.Rotate) // the save callback below shrinks s.Rotate, so the count is taken first
	// The list is written after every chunk: the services run, and a repeat that rotated an Endpoint again would end the identity its tenant
	// already set up (C1-r1-3).
	left, err := h.Rotate(ctx, s.Rotate, func(rest []string) error {
		s.Rotate = rest
		return saveState(ops, *s)
	})
	if len(left) == 0 && err == nil {
		fmt.Fprintf(out, "%d Endpoints were rotated\n", total)
		return 0, clearState(ops)
	}
	s.Rotate = left
	if serr := saveState(ops, *s); serr != nil {
		return len(left), errors.Join(err, serr)
	}
	return len(left), err
}

// qGateway asks whether a login code can be sent: the predicate of sms_available (ctrlz_fn.auth_public_config). It is configuration and
// not health, so an outage of a configured gateway does not stop a restore.
const qGateway = "SELECT 'gateway|' || (EXISTS (SELECT 1 FROM ctrlz.sms_gateways g WHERE g.role IN ('primary', 'fallback') AND NOT g.unusable_now))::text;\n"

// decide is the mode of the copy from what the live database holds (9.9): which flags a tenant in each state needs, and what it refuses.
func decide(o Options, exists bool, status string, openErasure int) (Spec, error) {
	sp := Spec{Tenant: o.Tenant, Only: o.Only, UndoErasure: o.UndoErasure, DryRun: o.DryRun}
	switch {
	case !exists:
		sp.Mode = ModeNew
		if len(o.Only) > 0 {
			return sp, errors.New("--only is for a tenant that exists; this tenant is gone, so it comes back whole")
		}
		if openErasure > 0 && !o.UndoErasure {
			return sp, errors.New("this tenant is in account_erasures: restoring it needs --undo-erasure REASON, for a person who asked for the account back")
		}
		if openErasure == 0 && o.UndoErasure {
			return sp, errors.New("--undo-erasure: this tenant has no erasure to undo")
		}
	case status == "deleting":
		sp.Mode = ModeUndoWindow
		if !o.UndoErasure {
			return sp, errors.New("this tenant is being deleted: putting it back needs --undo-erasure REASON")
		}
		if len(o.Only) > 0 {
			return sp, errors.New("--only is not combined with --undo-erasure")
		}
	default:
		sp.Mode = ModeOnly
		if o.UndoErasure {
			return sp, errors.New("--undo-erasure: this tenant is not being erased")
		}
		if len(o.Only) == 0 {
			return sp, errors.New("this tenant exists, so a restore needs --only profile:ID, rules:PROFILE or endpoint:ID: what the tenant removed on purpose stays removed")
		}
	}
	return sp, sp.validate()
}

// scopes and ids are the closed words of the audit row.
func scopes(sp Spec) (only, ids string) {
	if sp.UndoErasure {
		return "erasure", ""
	}
	if sp.Mode == ModeNew {
		return "whole", ""
	}
	var ks, is []string
	seen := map[string]bool{}
	for _, o := range sp.Only {
		if !seen[o.Kind] {
			seen[o.Kind] = true
			ks = append(ks, o.Kind)
		}
		is = append(is, o.ID.String())
	}
	sort.Strings(ks)
	return strings.Join(ks, ","), strings.Join(is, ",")
}

// Run is `ctrlz-host restore tenant`. The order is the one of 9.9 and of the rule that a console act that changes state is audited first:
// look at the live database, recover the point in a scratch, cut the tenant's rows out and move them into a staging schema of the live
// database, copy them in a dry run, write the audit row with the numbers of that dry run, and copy for real in one transaction that
// aborts if its numbers differ. The rotation of the Endpoints that came back follows the commit.
func Run(ctx context.Context, h Host, o Options) error {
	if o.Ops == "" {
		return errors.New("tenant restore: no ops directory")
	}
	// What an earlier run left to rotate goes first, so a second restore never stacks on a list nobody finished.
	// A dry run changes nothing, and so does not finish another run's rotation either.
	if o.DryRun {
		if st, err := loadState(o.Ops); err == nil && st != nil && len(st.Rotate) > 0 {
			o.say("Endpoints of an earlier tenant restore are still to rotate: run `ctrlz-host restore rotate-endpoint` before a real run")
		}
	} else if n, err := FinishRotation(ctx, h, o.Ops, o.Out); err != nil || n > 0 {
		if err == nil {
			err = errors.New("Endpoints of an earlier tenant restore are still to rotate")
		}
		return fmt.Errorf("tenant restore: %w (nothing new was started)", err)
	}
	// A staging schema that a killed run left holds a tenant's rows with their password hashes and sealed seeds, in the live database where every base
	// backup copies it: it goes before anything else is looked at (C1-r1-8). The host lock keeps another run from owning it.
	if _, err := h.Live(ctx, DropScript); err != nil {
		return fmt.Errorf("tenant restore: the live database did not answer: %w", err)
	}
	out, err := h.Live(ctx, fmt.Sprintf("SELECT 'tenant|' || status FROM ctrlz.tenants WHERE id = '%[1]s';\n"+
		"SELECT 'erasure|' || count(*) FROM ctrlz.account_erasures WHERE tenant_id = '%[1]s' AND undone_at IS NULL;\n", o.Tenant)+qGateway)
	if err != nil {
		return fmt.Errorf("tenant restore: the live database did not answer: %w", err)
	}
	exists, status, erasures, gateway := false, "", 0, false
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(ln), "|")
		switch {
		case len(f) == 2 && f[0] == "tenant":
			exists, status = true, f[1]
		case len(f) == 2 && f[0] == "erasure":
			erasures, _ = strconv.Atoi(f[1])
		case len(f) == 2 && f[0] == "gateway":
			gateway = f[1] == "true"
		}
	}
	sp, err := decide(o, exists, status, erasures)
	if err != nil {
		return fmt.Errorf("tenant restore: %w", err)
	}
	o.say("tenant %s: mode %s", o.Tenant, sp.Mode)
	// Nothing that proves a person is copied (9.9), so a user of a re-made account has only the SMS code, and after --undo-erasure no
	// administrator can give another way in (`sign_in_needed`). The operator learns it before the act, and before the long recovery.
	if sp.Mode == ModeNew && !gateway {
		o.say("no SMS gateway can send: the account comes back with no password, authenticator, passkey or recovery code, so its users cannot sign in until a gateway is set up")
		switch {
		case o.AcceptNoSignIn:
		case o.DryRun:
			o.say("the real run stops here unless --accept-no-sign-in is given")
		default:
			return errors.New("tenant restore: set up an SMS gateway first, or repeat with --accept-no-sign-in to bring the data back all the same; nothing was changed")
		}
	}

	if sp.Mode != ModeUndoWindow {
		if err := stageRows(ctx, h, o, sp); err != nil {
			return err
		}
		defer func() { _, _ = h.Live(context.WithoutCancel(ctx), DropScript) }()
	}

	// The dry run: the numbers the audit row will carry, and the Endpoints to rotate.
	dry := sp
	dry.DryRun = true
	script, err := CopyScript(dry)
	if err != nil {
		return err
	}
	out, err = h.Live(ctx, script)
	if err != nil {
		return fmt.Errorf("tenant restore: the dry run failed (nothing was changed): %w", err)
	}
	rep, err := ParseReport(out)
	if err != nil {
		return err
	}
	printReport(o, rep)
	if sp.Mode == ModeNew && !hasTenantRow(rep) {
		return errors.New("tenant restore: the tenant does not exist at that point in time: choose a later --to; nothing was changed")
	}
	if o.DryRun {
		o.say("dry run: nothing was changed")
		return nil
	}
	want := rep.Totals()
	if o.Counts != nil {
		*o.Counts = want
	}

	if len(rep.Rotate) > 0 {
		st := state{Tenant: o.Tenant.String()}
		for _, id := range rep.Rotate {
			st.Rotate = append(st.Rotate, o.Tenant.String()+" "+id.String())
		}
		if err := saveState(o.Ops, st); err != nil {
			return err
		}
	}
	onlyWords, ids := scopes(sp)
	fields := map[string]string{"tenant": o.Tenant.String(), "only": onlyWords, "inserted": strconv.Itoa(want.Inserted), "refused": strconv.Itoa(want.Refused)}
	if ids != "" {
		fields["only-ids"] = ids
	}
	if o.UndoErasure {
		fields["reason"] = o.Reason
	}
	if err := h.Note(ctx, fields); err != nil {
		return fmt.Errorf("tenant restore: the audit row was not written, so nothing was copied: %w", err)
	}

	real := sp
	real.DryRun = false
	real.Expect = &want
	script, err = CopyScript(real)
	if err != nil {
		return err
	}
	out, err = h.Live(ctx, script)
	if err != nil {
		return fmt.Errorf("tenant restore: the copy failed and was rolled back: %w", err)
	}
	if got, perr := ParseReport(out); perr != nil || got.Totals() != want {
		return errors.New("tenant restore: the copy's report differs from the dry run, which the database should have refused: check the live database before another run")
	}
	o.say("the copy is committed: %d rows inserted, %d refused", want.Inserted, want.Refused)
	if len(rep.Rotate) == 0 {
		return nil
	}
	if n, err := FinishRotation(ctx, h, o.Ops, o.Out); err != nil || n > 0 {
		if err == nil {
			err = errors.New("some Endpoints were not rotated")
		}
		return fmt.Errorf("tenant restore: the rows are in place but %w; run `ctrlz-host restore rotate-endpoint` to finish", err)
	}
	return nil
}

// stageRows recovers the point, cuts the tenant's rows out in the scratch, and puts them into the live database's staging schema.
func stageRows(ctx context.Context, h Host, o Options, sp Spec) error {
	o.say("recovering the point in a scratch database (this reads the whole base and WAL)")
	// The scratch goes whatever happens: its data directory holds every tenant's rows.
	defer func() { _ = h.ScratchStop(context.WithoutCancel(ctx)) }()
	if err := h.RecoverScratch(ctx); err != nil {
		return fmt.Errorf("tenant restore: the scratch recovery failed: %w", err)
	}
	ex, err := ExtractScript(sp.Tenant)
	if err != nil {
		return err
	}
	if _, err := h.ScratchRun(ctx, ex); err != nil {
		return fmt.Errorf("tenant restore: the rows could not be cut out of the scratch: %w", err)
	}
	path, err := h.ScratchDump(ctx)
	if err != nil {
		return fmt.Errorf("tenant restore: the dump of the scratch failed: %w", err)
	}
	if _, err := h.Live(ctx, DropScript); err != nil {
		_ = os.Remove(path)
		return err
	}
	if err := h.LoadStage(ctx, path); err != nil {
		return fmt.Errorf("tenant restore: the rows could not be loaded into the live database: %w", err)
	}
	return nil
}

func printReport(o Options, r Report) {
	for _, t := range r.Tables {
		switch {
		case t.Absent:
			o.say("  %-24s the recovered schema has no such table", t.Table)
		case t.Selected > 0:
			o.say("  %-24s %d asked, %d already there, %d inserted, %d refused", t.Table, t.Selected, t.Present, t.Inserted, t.Refused)
		}
	}
	if r.PlanDefault {
		o.say("  the plan of the tenant is gone: it is on the default plan")
	}
	if r.Kept {
		o.say("  the deletion had ended a suspension or a hold: the account comes back with it")
	}
	if r.NoFacts {
		o.say("  this release does not record what a deletion ended: the account comes back with no suspension or hold it had before; check it and set them again")
	}
	if r.Unsettled {
		o.say("  a restore left a number of this account to settle: it comes back suspended. Run `ctrlz restore phone %s`, then an admin activates it", o.Tenant)
	}
	if len(r.Rotate) > 0 {
		o.say("  %d Endpoints come back disabled and are rotated after the commit", len(r.Rotate))
	}
}

// hasTenantRow is true when the dry run found the tenant's own row in the recovered point.
func hasTenantRow(r Report) bool {
	for _, t := range r.Tables {
		if t.Table == "tenants" {
			return t.Selected > 0
		}
	}
	return false
}

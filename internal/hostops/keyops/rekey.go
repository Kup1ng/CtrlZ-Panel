package keyops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Refusal is a command that would not start, or stopped before it changed anything a container or a row can see.
type Refusal struct{ msg string }

func (r *Refusal) Error() string { return r.msg }

func refuse(format string, args ...any) error { return &Refusal{fmt.Sprintf(format, args...)} }

// ErrDeclined is the answer no to a command's question: nothing was changed.
var ErrDeclined = errors.New("not confirmed; nothing changed")

// Options are the choices of one `rekey` run.
type Options struct {
	Domain string
	// NewKey makes a further key although an earlier rotation still keeps an older line.
	NewKey bool
	// Early removes an older line although values no table counts may still be in use under it.
	Early bool
	// NoBackup removes an older line although no backup holds the new one.
	NoBackup bool
	// NewRoot says kek_root was made after the old one was lost (AUTH 8.5).
	NewRoot bool
	// EndClaimLinks removes an older line of auth_mac although claim links name it, which ends those links (AUTH 8.4 step 3).
	// Only claim links: a sealed value holds its line whatever is asked.
	EndClaimLinks bool
	Out           io.Writer
	// Confirm is asked once, with what the run is about to do. Nil says yes.
	Confirm func(plan []string) (bool, error)
	// ConfirmPhrase asks the operator to type phrase, before claim links are ended (the links are the tenants', and nothing
	// brings them back) and before a key number that stored values name is derived again. No `--yes` answers it. Nil says no.
	ConfirmPhrase func(phrase string) (bool, error)
}

// Outcome is how a run ended.
type Outcome struct {
	// Kept are the older lines still in the key file, with why.
	Kept []Line
	// NeedBackup is set when lines are free to go and are kept only because no backup holds the new key.
	NeedBackup bool
}

// Done reports whether nothing is left of the rotation.
func (o Outcome) Done() bool { return len(o.Kept) == 0 }

// planRun is which key this run is about: the one an unfinished run was making, the newest one when the file still holds an
// older line (a rotation made by hand, or one whose record was lost), or a new one.
//
// A run that was itself asked for a further key and stopped before its end is carried on by the same command: the operator is
// told to run it again, and that must not make one key more each time.
func planRun(prev *Run, numbers []uint16, newKey bool) Run {
	newest := numbers[len(numbers)-1]
	// A record that points elsewhere belongs to a file that was since replaced (a restore, a hand edit) and says nothing.
	if prev != nil && (prev.To == newest || uint32(prev.To) == uint32(newest)+1) {
		run := *prev
		if run.Ended {
			// What was asked for was done; only what still held an older line is left.
			run.NewKey, run.Ended = false, false
		}
		if !newKey || run.NewKey {
			if run.To != newest {
				run.Removing = nil
			}
			return run
		}
	}
	if !newKey && len(numbers) > 1 {
		return Run{To: newest}
	}
	return Run{To: newest + 1, NewKey: newKey}
}

type rekey struct {
	ctx context.Context
	w   World
	o   Options
	p   Profile
	rec Record
	run Run
	// derive is whether this run adds a key to the file.
	derive bool
	// foreignRoot is set when kek_root is not the one the newest key came from (--new-root).
	foreignRoot bool
	// ahead is the highest number that stored values name above the newest line of the file, set when a run without
	// --new-root is about to add a key to such a file.
	ahead uint16
	// sameRoot is set when --new-root takes a number above a lost one from the root the newest key came from.
	sameRoot bool
	// endLinks is set once the operator typed that the claim links of the older lines may end.
	endLinks bool
	// ending is how many claim links the removal of this run would end.
	ending int64
	// changed is set from the first change of a key file, a container or a stored value: a failure after it is no refusal.
	changed bool
}

// Rekey is `ctrlz rekey DOMAIN`, the steps of AUTH 8.4 in their order: a new key in the file, the containers that read it
// recreated, the secrets backed up, the stored values re-encrypted, and the older lines removed once nothing uses them.
//
// Each step looks at the files and rows as they are and does what is left, so a run that stopped anywhere is finished by running
// the command again. The record only says which key the run was making and whether a removal had begun.
func Rekey(ctx context.Context, w World, o Options) (Outcome, error) {
	p, ok := ProfileOf(o.Domain)
	if !ok {
		return Outcome{}, refuse("unknown key domain %q", o.Domain)
	}
	if o.Domain == keyring.DomainCertWrap {
		return Outcome{}, refuse("%s: %v", o.Domain, ErrReserved)
	}
	if o.EndClaimLinks && o.Domain != keyring.DomainAuthMAC {
		return Outcome{}, refuse("--end-claim-links is for %s: claim links are tagged under no other key", keyring.DomainAuthMAC)
	}
	r := &rekey{ctx: ctx, w: w, o: o, p: p}

	// Everything that can refuse comes first, before the first change.
	text, numbers, written, err := readKeys(w, p.Domain)
	if err != nil {
		return Outcome{}, err
	}
	defer func() { text.Wipe() }()
	rows, err := w.Rows(ctx)
	if err != nil {
		return Outcome{}, refuse("the database cannot be read, so it cannot be told what still uses a key (is the stack up?): %v", err)
	}
	if r.rec, err = w.Record(p.Domain); err != nil {
		return Outcome{}, refuse("the record of an earlier run cannot be read: %v", err)
	}
	r.rec = r.rec.bound(written)
	if r.rec.InUse == nil {
		r.rec.InUse = map[uint16]time.Time{}
	}
	// A rollback can leave a release whose script has none of the verbs: the key file would be written and no container would
	// ever be started on it by this command.
	if err := probe(ctx, w); err != nil {
		return Outcome{}, err
	}
	newest := numbers[len(numbers)-1]
	r.run = planRun(r.rec.Run, numbers, o.NewKey)
	if o.NewRoot {
		if err := r.planNewRoot(text, newest, rows); err != nil {
			return Outcome{}, err
		}
	}
	r.derive = r.run.To != newest
	var next secret.Bytes
	defer func() { next.Wipe() }()
	if r.derive {
		if next, err = r.newKeyFile(text); err != nil {
			return Outcome{}, err
		}
		if named := rows.Numbers(p.Domain); !o.NewRoot && len(named) > 0 && named[len(named)-1] > newest {
			r.ahead = named[len(named)-1]
		}
	}

	r.ending = r.claimLinksToEnd(numbers, rows)
	if plan := r.plan(numbers, rows); plan != nil && o.Confirm != nil {
		yes, err := o.Confirm(plan)
		if err != nil {
			return Outcome{}, err
		}
		if !yes {
			return Outcome{}, ErrDeclined
		}
	}
	// Where the root in place is not the one the named key came from, the number gets a second, different key, and a loss
	// that was not recorded yet could never be: the number would count as present. So a person says it, and no flag.
	if r.ahead > 0 {
		yes, err := r.typed(fmt.Sprintf("derive key %d of %s", r.run.To, p.Domain))
		if err != nil {
			return Outcome{}, err
		}
		if !yes {
			return Outcome{}, ErrDeclined
		}
	}
	// The file cannot show whether the root of its newest key is a new one or a leaked one that was copied back. A person who
	// takes a key from it says so, and no flag does.
	if r.sameRoot {
		yes, err := r.typed(fmt.Sprintf("derive key %d of %s from the same root", r.run.To, p.Domain))
		if err != nil {
			return Outcome{}, err
		}
		if !yes {
			return Outcome{}, ErrDeclined
		}
	}
	if r.ending > 0 {
		yes, err := r.typed("end claim links " + strconv.FormatInt(r.ending, 10))
		if err != nil {
			return Outcome{}, err
		}
		if !yes {
			return Outcome{}, ErrDeclined
		}
		r.endLinks = true
	}

	// A power cut while a key file was being replaced leaves a copy of its lines beside it, which every later backup of the
	// secrets would take along, a key that was since removed with it.
	switch n, err := w.CleanTemp(); {
	case err != nil:
		return Outcome{}, refuse("a copy of a key file that an interrupted write left in the secrets directory cannot be removed: %v", err)
	case n > 0:
		r.say("removed %d file(s) with key lines that an interrupted write left in the secrets directory", n)
	}
	prev := r.rec.Run
	if err := r.save(); err != nil {
		return Outcome{}, refuse("the record of this run cannot be written: %v", err)
	}
	if r.derive {
		if err := r.note(); err != nil {
			// The run never began: the record goes back to what it was, so that a later `rekey` does not take it for one to finish.
			r.rec.Run = prev
			_ = w.SaveRecord(p.Domain, r.rec)
			return Outcome{}, refuse("the audit note was not written, so the key file was not changed (is the admin container up?): %v", err)
		}
		if err := w.WriteKeyFile(p.Domain, next); err != nil {
			return Outcome{}, fmt.Errorf("writing the new key file: %w", err)
		}
		r.changed = true
		r.say("key %d added to kek_%s", r.run.To, p.Domain)
		text.Wipe()
		if text, numbers, written, err = readKeys(w, p.Domain); err != nil {
			return Outcome{}, err
		}
		if err := r.bind(written); err != nil {
			return Outcome{}, err
		}
	}
	if err := r.publish(text); err != nil {
		return Outcome{}, err
	}
	// The containers read the file at their start, so they are recreated once for the new key, and once more when a removal had
	// begun and they may still hold the lines taken out.
	if r.rec.InUse[r.run.To].IsZero() || len(r.run.Removing) > 0 {
		r.changed = true
		if err := r.recreate(); err != nil {
			return Outcome{}, err
		}
		if r.rec.InUse[r.run.To].IsZero() {
			r.rec.InUse[r.run.To] = w.Now().UTC()
		}
		if !anyOf(numbers, r.run.Removing) {
			r.run.Removing = nil
		}
		if err := r.save(); err != nil {
			return Outcome{}, err
		}
	}
	// The new key is backed up before anything is sealed under it in bulk.
	setUp, backed := r.backUp()

	if p.Rewrap != RewrapNone && len(numbers) > 1 {
		r.say("re-encrypting the stored values of %s under key %d", p.Domain, r.run.To)
		r.changed = true
		if err := w.Rewrap(ctx, p.Domain, p.Rewrap); err != nil {
			return Outcome{}, fmt.Errorf("not every value was re-encrypted, so every older key stays. `sudo ctrlz keys status` says what is left: %w", err)
		}
	}
	return r.remove(setUp, backed)
}

// probe asks whether the release in place has the script verbs of the key commands.
func probe(ctx context.Context, w World) error {
	if err := w.Probe(ctx); err != nil {
		return refuse("the release in /opt/ctrlz/current has no key commands in its host-compose.sh (an older release, after a rollback or `restore --release`, or a damaged one): upgrade to a release that has them, then run this again; nothing was changed: %v", err)
	}
	return nil
}

// planNewRoot turns the plan into one that ends with a key of the root now in place. A run without --new-root carries on an older
// line by hand; with it, that would leave the newest key on the lost root, which a later loss of the file could not bring back,
// and which a thief who had the old root keeps.
func (r *rekey) planNewRoot(current secret.Bytes, newest uint16, rows Rows) error {
	root, err := r.root()
	if err != nil {
		return err
	}
	defer root.Wipe()
	prov, err := keyring.Identify(root, r.p.Domain, current)
	if err != nil {
		return refuse("%v", err)
	}
	r.foreignRoot = !prov.NewestFromRoot()
	if r.foreignRoot && r.run.To == newest {
		r.run = Run{To: newest + 1, NewKey: r.o.NewKey}
	}
	// A run that already wrote its key derives nothing, so there is no root to judge.
	if r.run.To == newest {
		return nil
	}
	var top uint16
	if named := rows.Numbers(r.p.Domain); len(named) > 0 {
		top = named[len(named)-1]
	}
	// The operator says the root is new and it is not: whoever has the old one derives the key made now, and the run would
	// still end with "done". The one exception is a file that lacks a number which rows name: it was made again after a
	// loss, so the root of its newest key is the new one already, and only a number above the lost one is left to take.
	if !r.foreignRoot && top <= newest {
		return refuse("kek_root is the root that key %d of kek_%s came from, so a key made now would come from that same root and --new-root would replace nothing. If that root leaked, move it out of the secrets directory, make a new one (`sudo env CTRLZ_NEW_KEK_ROOT=1 sh /opt/ctrlz/current/scripts/host-compose.sh gen-secrets VERSION`) and run this again; if the root is not in doubt, run this without --new-root", newest, r.p.Domain)
	}
	r.sameRoot = !r.foreignRoot
	// Above every number that rows name: the key of another root under one of those numbers would look like the lost one, and
	// then neither declare-lost nor status could tell that the values are unreadable.
	if top >= r.run.To && top < 65535 {
		r.run.To = top + 1
	}
	return nil
}

// claimLinksToEnd is how many claim links would answer 404 once this run has removed what it may.
func (r *rekey) claimLinksToEnd(numbers []uint16, rows Rows) int64 {
	if !r.o.EndClaimLinks {
		return 0
	}
	var n int64
	for _, l := range r.judgeAfter(numbers, rows, true) {
		if l.Hold == Free {
			n += l.Links
		}
	}
	return n
}

// judgeAfter judges the lines as they will be: a key this run adds makes the present newest an older one.
func (r *rekey) judgeAfter(numbers []uint16, rows Rows, endLinks bool) []Line {
	if r.derive {
		numbers = append(slices.Clone(numbers), r.run.To)
	}
	return judge(r.p, numbers, rows, r.rec.InUse, r.w.Now(), r.o.Early, endLinks)
}

// remove takes out the older lines that nothing uses, and ends the run when none is left.
func (r *rekey) remove(setUp, backed bool) (Outcome, error) {
	d := r.p.Domain
	text, numbers, _, err := readKeys(r.w, d)
	if err != nil {
		return Outcome{}, err
	}
	defer text.Wipe()
	// Counted again: the rewrap has moved values since the first count.
	rows, err := r.w.Rows(r.ctx)
	if err != nil {
		return Outcome{}, fmt.Errorf("counting what still uses the older keys: %w", err)
	}
	lines := judge(r.p, numbers, rows, r.rec.InUse, r.w.Now(), r.o.Early, r.endLinks)
	free := numbersOf(lines, Free)
	var out Outcome
	if len(free) > 0 && !backed && !r.o.NoBackup {
		out.NeedBackup = true
		free = nil
	}
	if len(free) > 0 {
		// A row of its own for the removal (AUTH 8.4 step 5): it is what ends sessions, tokens and links, and the row written
		// before the key was added says nothing of it.
		if err := r.note(); err != nil {
			if !r.changed {
				return Outcome{}, refuse("the audit note was not written, so no key was removed (is the admin container up?): %v", err)
			}
			return Outcome{}, fmt.Errorf("the audit note for the removal was not written, so no key was removed: %w", err)
		}
		r.run.Removing = free
		if err := r.save(); err != nil {
			return Outcome{}, err
		}
		less, err := keyring.RemoveFileLines(d, text.Reveal(), free)
		if err != nil {
			return Outcome{}, err
		}
		next := secret.NewBytes(less)
		clear(less)
		defer next.Wipe()
		if err := r.w.WriteKeyFile(d, next); err != nil {
			return Outcome{}, fmt.Errorf("writing the key file without the old keys: %w", err)
		}
		r.say("key %s removed from kek_%s", list(free), d)
		left, _, written, err := readKeys(r.w, d)
		if err != nil {
			return Outcome{}, err
		}
		left.Wipe()
		if err := r.bind(written); err != nil {
			return Outcome{}, err
		}
		var links int64
		for _, l := range lines {
			if slices.Contains(free, l.N) {
				links += l.Links
			}
		}
		if links > 0 {
			r.say("the claim links of %d Endpoints now answer 404 until their owners make a New link: tell them", links)
		}
		if err := r.publish(next); err != nil {
			return Outcome{}, err
		}
		if err := r.recreate(); err != nil {
			return Outcome{}, err
		}
		r.run.Removing = nil
		if err := r.save(); err != nil {
			return Outcome{}, err
		}
		setUp, backed = r.backUp()
	}
	for _, l := range lines {
		if !slices.Contains(free, l.N) {
			out.Kept = append(out.Kept, l)
		}
	}
	r.tell(out)
	// A backup that failed keeps the run open, so the next one writes the set: the newest backup should hold the file as it is.
	if len(out.Kept) == 0 && (backed || !setUp || r.o.NoBackup) {
		r.rec.Run = nil
		if err := r.w.SaveRecord(d, r.rec); err != nil {
			return Outcome{}, err
		}
		return out, nil
	}
	// Every step was done: what is left waits for something. A later --new-key is a new request.
	r.run.Ended = true
	if err := r.save(); err != nil {
		return Outcome{}, err
	}
	return out, nil
}

func (r *rekey) root() (secret.Bytes, error) {
	root, err := r.w.Root()
	if err != nil {
		return secret.Bytes{}, refuse("a new key is derived from kek_root, which cannot be read: put it back in the secrets directory and run this again (%v)", err)
	}
	return root, nil
}

// newKeyFile is the key file with the next number, derived from kek_root, computed before anything is written so that a root
// that is missing or is not the one of the file refuses the run.
func (r *rekey) newKeyFile(current secret.Bytes) (secret.Bytes, error) {
	root, err := r.root()
	if err != nil {
		return secret.Bytes{}, err
	}
	defer root.Wipe()
	// Only the flag of this run turns the proof of the root off: a flag remembered from a run that was refused would derive from
	// whatever root is in place by then.
	if r.o.NewRoot {
		next, err := keyring.RotateToNewRootAt(root, r.p.Domain, current, r.run.To)
		if err != nil {
			return secret.Bytes{}, refuse("%v", err)
		}
		return next, nil
	}
	next, n, err := keyring.Rotate(root, r.p.Domain, current)
	if errors.Is(err, keyring.ErrRootMismatch) {
		return secret.Bytes{}, refuse("kek_root is not the root the newest key of kek_%s came from: put that one back, or, if it is lost for good, run again with --new-root (AUTH 8.5)", r.p.Domain)
	}
	if err != nil {
		return secret.Bytes{}, refuse("%v", err)
	}
	if n != r.run.To {
		next.Wipe()
		return secret.Bytes{}, refuse("kek_%s changed while this ran: run it again", r.p.Domain)
	}
	return next, nil
}

// noNewKey says that this run adds no key, which an operator who came to replace a leaked one has to hear.
func (r *rekey) noNewKey() string {
	again := "`sudo ctrlz rekey " + r.p.Domain + " --new-key --early"
	// A claim link would keep the leaked key in the file otherwise.
	if r.p.Domain == keyring.DomainAuthMAC {
		again += " --end-claim-links"
	}
	again += "`"
	var root string
	if r.o.NewRoot {
		root = fmt.Sprintf(". Key %d comes from the kek_root in place: if that root is one that leaked, it is not replaced until a new one is made", r.run.To)
	}
	if r.o.NewKey {
		return fmt.Sprintf("no new key is made: the run that asked for one stopped before its end and is finished now, with key %d. If key %d itself may have leaked, run %s once more after it", r.run.To, r.run.To, again) + root
	}
	return fmt.Sprintf("no new key is made: key %d stays the encrypting key. If it may have leaked, run %s instead", r.run.To, again) + root
}

// plan is what the run is about to change, in words for the question. Nil means it changes nothing a person has to agree to.
func (r *rekey) plan(numbers []uint16, rows Rows) []string {
	newest := r.run.To
	recreate := r.derive || r.rec.InUse[newest].IsZero() || len(r.run.Removing) > 0
	lines := r.judgeAfter(numbers, rows, r.o.EndClaimLinks)
	older := len(numbers) > 1 || r.derive
	if !recreate && !(older && r.p.Rewrap != RewrapNone) && len(numbersOf(lines, Free)) == 0 {
		return nil
	}
	var out []string
	if r.derive {
		out = append(out, fmt.Sprintf("add key %d to kek_%s, which encrypts from then on", newest, r.p.Domain))
		switch {
		case r.foreignRoot:
			out = append(out, "the new key comes from the kek_root now in the secrets directory, which is NOT the one the newest key came from (--new-root): go on only if it is the root you made for this")
		case r.o.NewRoot:
			out = append(out, fmt.Sprintf("key %d is above the numbers that stored values name and comes from the same kek_root as the newest key of the file (--new-root): go on only if that is a root you made after the old one, not one that leaked. You will be asked to type it", newest))
		}
		if r.ahead > 0 {
			out = append(out, fmt.Sprintf("stored values name key %d, which kek_%s does not hold. Key %d is derived from the kek_root in place, and is the key those values were made with only if that root is the one they had. If the key was lost together with its root, do not go on: record the loss with `sudo ctrlz keys declare-lost %s --key-number %d`, then run `sudo ctrlz rekey %s --new-root`, which takes a number above it. You will be asked to type it", r.ahead, r.p.Domain, newest, r.p.Domain, r.ahead, r.p.Domain))
		}
		out = append(out, rotationEffects(r.p.Domain)...)
	} else {
		out = append(out, r.noNewKey())
	}
	if recreate {
		out = append(out, "recreate "+strings.Join(r.p.Services, ", then ")+": a short stop of each")
	}
	if older && r.p.Rewrap != RewrapNone {
		out = append(out, fmt.Sprintf("re-encrypt the stored values of %s under key %d", r.p.Domain, newest))
	}
	if older {
		out = append(out, "remove the older keys once nothing uses them")
	}
	if r.o.Early && r.p.Wait > 0 {
		out = append(out, "NOW, without waiting, so what is made under an older key ends:")
		for _, e := range removalEffects(r.p.Domain) {
			out = append(out, "  "+e)
		}
	}
	if r.ending > 0 {
		out = append(out, fmt.Sprintf("END the claim links of %d Endpoints: they answer 404 until their owners make a New link and open it from each network again. You will be asked to type it", r.ending))
	} else if r.o.EndClaimLinks {
		out = append(out, "no claim link is ended by this run: none names a line that may go now (a line inside its wait goes only with --early)")
	}
	if r.o.NoBackup {
		out = append(out, "remove the older keys although no backup holds the new one: a server lost before the next backup loses what was sealed under it")
	}
	return out
}

func (r *rekey) save() error {
	run := r.run
	run.Removing = slices.Clone(r.run.Removing)
	r.rec.Run = &run
	return r.w.SaveRecord(r.p.Domain, r.rec)
}

// bind notes that the record's times are for the key file written at written, which this run has just made. It is saved at
// once: a stop before that leaves times that bound() drops, which only makes a wait start again.
func (r *rekey) bind(written time.Time) error {
	r.rec.File = written
	return r.save()
}

// typed asks for one line that nothing answers for the operator.
func (r *rekey) typed(phrase string) (bool, error) {
	if r.o.ConfirmPhrase == nil {
		return false, nil
	}
	return r.o.ConfirmPhrase(phrase)
}

// note writes a row of the audit chain before a change of the key file (rule console-state-change-is-audited): a key is added or
// removed only with a row that says so.
func (r *rekey) note() error {
	return r.w.Note(r.ctx, "key.rotated", r.p.Domain, r.run.To)
}

// publish writes the public half of a signing key from the key file as it is. It is a pure function of that file, so writing it
// again is always right.
func (r *rekey) publish(text secret.Bytes) error {
	if !r.p.HasPublic() {
		return nil
	}
	pub, err := keyring.PublicText(r.p.Domain, text)
	if err != nil {
		return err
	}
	if err := r.w.WritePublic(r.p.Domain, pub); err != nil {
		return fmt.Errorf("writing the public half: %w", err)
	}
	return nil
}

func (r *rekey) recreate() error {
	for _, s := range r.p.Services {
		r.say("recreating %s", s)
		if err := r.w.Recreate(r.ctx, s); err != nil {
			return fmt.Errorf("%s did not come up again with the key file as it is now: see its log, then run this again: %w", s, err)
		}
	}
	return nil
}

func (r *rekey) backUp() (setUp, backed bool) {
	setUp, err := r.w.SaveSecrets(r.ctx)
	switch {
	case err != nil:
		r.say("the backup of the secrets FAILED: %v", err)
		return true, false
	case !setUp:
		r.say("no backup is set up on this server (`ctrlz backup init`), so the new key exists only here and in kek_root")
		return false, false
	}
	r.say("the newest backup of the secrets holds the key file as it is now")
	return true, true
}

// tell says what stays and what ends it.
func (r *rekey) tell(out Outcome) {
	d := r.p.Domain
	if !r.derive {
		r.say("%s", r.noNewKey())
	}
	if len(out.Kept) == 0 {
		r.say("done: key %d is the only key of %s", r.run.To, d)
		return
	}
	cmd := r.again()
	if out.NeedBackup {
		r.say("key %s is free to go and is kept until a backup holds the new one: set up the backup (`sudo ctrlz backup init`) or mend it, then run `%s` again; or run `%s --no-backup`", list(numbersOf(out.Kept, Free)), cmd, cmd)
	}
	for _, l := range out.Kept {
		switch {
		case l.Hold == HeldByRows:
			r.say("key %d is kept: %d stored values name it. %s", l.N, l.Rows, rowsAdvice(d, cmd))
		case l.Hold == HeldByTime:
			r.say("key %d is kept until %s: values made under it may be in use until then. Run `%s` after that; --early ends them now", l.N, until(l.Until), cmd)
		}
	}
}

// again is the command that goes on with what this run left. It has the options of this run, since none is remembered and
// without --early or --end-claim-links a leaked key stays accepted. --new-key is left out: it would make one key more.
// --new-root is left out too: the key is written, and the flag would only ask for kek_root on the server again.
func (r *rekey) again() string {
	cmd := "sudo ctrlz rekey " + r.p.Domain
	if r.o.Early {
		cmd += " --early"
	}
	if r.o.EndClaimLinks {
		cmd += " --end-claim-links"
	}
	if r.o.NoBackup {
		cmd += " --no-backup"
	}
	return cmd
}

// until is the end of a wait in words: the wait of a key that no `rekey` has put in use yet has not started.
func until(t time.Time) string {
	if t.IsZero() {
		return "a wait that has not started yet"
	}
	return day(t)
}

// rowsAdvice is what ends the rows that hold an old key. cmd is the command to run once they are gone.
func rowsAdvice(domain, cmd string) string {
	then := "run `" + cmd + "` again"
	switch domain {
	case keyring.DomainDOHToken:
		return "Nothing re-encrypts them: each owner rotates the Resolver of the Endpoint (and makes a New link), then " + then
	case keyring.DomainAuthMAC:
		return "These are claim links: they stay until their owners make a New link, then " + then + ". After a leak, end them now instead with `sudo ctrlz rekey " + domain + " --early --end-claim-links`"
	case keyring.DomainSMSCred, keyring.DomainOTPDelivery:
		return "Queued messages finish within the hour: then " + then
	}
	return "Run `" + cmd + "` again; `sudo ctrlz keys status` says what cannot be opened"
}

// rotationEffects is what the change of the newest key itself ends (AUTH 8.4), before any removal.
func rotationEffects(domain string) []string {
	switch domain {
	case keyring.DomainAuthMAC:
		return []string{"codes already sent stop matching and the throttle counters start again, the long ones too: do this in a quiet time, never because of a run of wrong codes"}
	case keyring.DomainAdminMAC:
		return []string{"the throttle counters of the admin site start again, the long ones too"}
	}
	return nil
}

// removalEffects is what ends when an older line is removed before the values under it have, from the registry of key uses.
func removalEffects(domain string) []string {
	var out []string
	for _, u := range keyring.UsesOf(domain) {
		if u.Label == keyring.LabelThrottle || u.Label == keyring.LabelOTP || u.Label == keyring.LabelClaimLink {
			// The first two ended at the rotation itself; claim links are rows and hold the line.
			continue
		}
		out = append(out, fmt.Sprintf("%s (in use up to %s): %s", u.What, keyring.LifeText(u.Life), u.IfRemoved))
	}
	return out
}

func (r *rekey) say(format string, args ...any) {
	if r.o.Out != nil {
		fmt.Fprintf(r.o.Out, format+"\n", args...)
	}
}

// readKeys reads the key file of a domain, the numbers in it and when it was written.
func readKeys(w World, domain string) (secret.Bytes, []uint16, time.Time, error) {
	text, written, err := w.KeyFile(domain)
	if err != nil {
		return secret.Bytes{}, nil, time.Time{}, refuse("kek_%s cannot be read: %v", domain, err)
	}
	numbers, err := keyring.FileNumbers(domain, text.Reveal())
	if err != nil {
		text.Wipe()
		return secret.Bytes{}, nil, time.Time{}, refuse("kek_%s is not a key file: %v", domain, err)
	}
	return text, numbers, written, nil
}

func list(numbers []uint16) string {
	s := make([]string, len(numbers))
	for i, n := range numbers {
		s[i] = strconv.Itoa(int(n))
	}
	return strings.Join(s, ", ")
}

func day(t time.Time) string { return t.UTC().Format("2006-01-02 15:04 UTC") }

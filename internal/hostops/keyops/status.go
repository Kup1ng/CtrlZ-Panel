package keyops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// Class is how a domain, or the whole report, stands. The host command turns it into its exit code.
type Class int

const (
	// ClassOK: one key, every stored value names it or nothing is stored, nothing to do.
	ClassOK Class = iota
	// ClassPending: a rotation is not finished (something to run, or a date to wait for).
	ClassPending
	// ClassMissing: stored values name a key that is not there or that does not open them, or a key file is missing or damaged.
	ClassMissing
	// ClassUnknown: the database could not be read, so what uses a key is not known, or a container could not say whether
	// the stored values open.
	ClassUnknown
)

// Version is one key number of a domain, in the key file or named by rows.
type Version struct {
	N      uint16
	InFile bool
	Newest bool
	Rows   []ColumnCount
	// Since is when the containers took it into use, when a `rekey` recorded it.
	Since time.Time
	// Line is how an older line in the file is judged.
	Line Line
	// Unopened are the values that name this number and that the container holding the key could not open.
	Unopened int64
	// Void is a removed line that only claim links still name: they answer 404, and nothing is unreadable.
	Void bool
}

// Domain is where one key domain stands.
type Domain struct {
	Name     string
	Reserved bool
	// File is why the key file could not be read; nil when it was.
	File     error
	Written  time.Time
	Versions []Version
	Next     string
	Class    Class
	rewrap   Rewrap
	// proven is true when the container that holds the key opened the stored values; CheckErr is why it could not.
	proven   bool
	CheckErr error
}

// Report is `keys status`: every domain, in the order of keyring.Domains.
type Report struct {
	Domains []Domain
	// RowsErr is why the database could not be read.
	RowsErr error
	Now     time.Time
}

// Inspect reads where every domain stands. It changes nothing.
func Inspect(ctx context.Context, w World) Report {
	rep := Report{Now: w.Now()}
	rows, err := w.Rows(ctx)
	rep.RowsErr = err
	for _, d := range keyring.Domains() {
		rep.Domains = append(rep.Domains, inspect(ctx, w, d, rows, err == nil, rep.Now))
	}
	return rep
}

func inspect(ctx context.Context, w World, domain string, rows Rows, counted bool, now time.Time) Domain {
	out := Domain{Name: domain}
	if domain == keyring.DomainCertWrap {
		out.Reserved = true
		return out
	}
	p, _ := ProfileOf(domain)
	out.rewrap = p.Rewrap
	rec, recErr := w.Record(domain)
	var numbers []uint16
	text, written, err := w.KeyFile(domain)
	if err == nil {
		numbers, err = keyring.FileNumbers(domain, text.Reveal())
		text.Wipe()
	}
	out.File, out.Written = err, written
	// The times of a file that something else wrote since say nothing about it, as `rekey` judges them.
	rec = rec.bound(written)
	var newest uint16
	if len(numbers) > 0 {
		newest = numbers[len(numbers)-1]
	}
	all := slices.Clone(numbers)
	for _, n := range rows.Numbers(domain) {
		if !slices.Contains(all, n) {
			all = append(all, n)
		}
	}
	slices.Sort(all)
	// A key number says which key a value claims and not that the key opens it: after a total loss the files made again start at
	// 1, the number the unreadable values name (AUTH 8.4 step 4). Where a container holds the key, it is asked.
	var opened map[uint16]Opened
	if counted && err == nil && p.Rewrap != RewrapNone && slices.ContainsFunc(numbers, func(n uint16) bool { return rows.Under(domain, n) > 0 }) {
		opened, out.CheckErr = w.Opens(ctx, domain)
		out.proven = out.CheckErr == nil
	}
	lines := judge(p, numbers, rows, rec.InUse, now, false, false)
	var missing, shut []uint16
	for n, o := range opened {
		if o.Total > o.Open {
			shut = append(shut, n)
		}
	}
	slices.Sort(shut)
	for _, n := range all {
		v := Version{N: n, InFile: slices.Contains(numbers, n), Rows: rows.Columns(domain, n), Since: rec.InUse[n]}
		v.Newest = v.InFile && n == newest
		if i := slices.IndexFunc(lines, func(l Line) bool { return l.N == n }); i >= 0 {
			v.Line = lines[i]
		}
		if o := opened[n]; v.InFile {
			v.Unopened = o.Total - o.Open
		}
		// A line below the newest that only claim links name is one that `rekey --end-claim-links` removed, or one that was
		// removed by hand: nothing stored is unreadable either way, and it must not read as a lost key for as long as one
		// owner has not made a New link.
		v.Void = !v.InFile && n < newest && rows.ClaimLinks(domain, n) == rows.Under(domain, n)
		if !v.InFile && !v.Void {
			missing = append(missing, n)
		}
		out.Versions = append(out.Versions, v)
	}

	rekeyCmd := "sudo ctrlz rekey " + domain
	switch {
	case errors.Is(err, os.ErrNotExist):
		out.Class = ClassMissing
		out.Next = "put kek_" + domain + " back: from a backup of the secrets, or derived again from kek_root (`sudo sh /opt/ctrlz/current/scripts/host-compose.sh gen-secrets VERSION`); then " + recreateAdvice(p)
	case err != nil:
		out.Class = ClassMissing
		out.Next = "repair kek_" + domain + ": put it back from a backup of the secrets; then " + recreateAdvice(p)
	case !counted:
		out.Class, out.Next = ClassUnknown, "start the stack and run this again"
	case len(missing) > 0:
		out.Class, out.Next = ClassMissing, missingAdvice(p, missing, rec.Recorded)
	// A mark that no stored value answers to any more is a run that finished and was stopped before it could say so.
	case rec.Lost != 0 && rows.Under(domain, rec.Lost) > 0 && (!out.proven || slices.Contains(shut, rec.Lost)):
		out.Class = ClassPending
		out.Next = fmt.Sprintf("a declare-lost stopped half way: `sudo ctrlz keys declare-lost %s --key-number %d`", domain, rec.Lost)
	case len(shut) > 0:
		out.Class, out.Next = ClassMissing, shutAdvice(p, shut[0])
	case out.CheckErr != nil:
		out.Class, out.Next = ClassUnknown, fmt.Sprintf("whether the stored values open could not be checked (%v): run this again when the stack is up and no other key command runs", out.CheckErr)
	case recErr != nil:
		out.Class, out.Next = ClassUnknown, "the record of the last rotation cannot be read: "+recErr.Error()
	// Before any advice about older lines: until the run is finished the services may not hold this file, and what owners or
	// users do meanwhile is sealed or tagged under the key they do hold, which may be the one being replaced.
	case stopped(rec.Run, newest):
		out.Class = ClassPending
		held := "the services may not hold the key file as it is now"
		if len(rec.Run.Removing) > 0 {
			held = "the services may still accept key " + list(rec.Run.Removing) + ", which the run was removing"
		}
		out.Next = "a rotation stopped before its end and " + held + ": run `" + rekeyCmd + "` again, with the same flags as before"
	case len(numbers) > 1 && rec.InUse[newest].IsZero():
		out.Class = ClassPending
		out.Next = fmt.Sprintf("`%s` (no `rekey` is known to have started the services on key %d: it does, and goes on with the rotation)", rekeyCmd, newest)
	case len(numbers) > 1:
		out.Class = ClassPending
		out.Next = nextRotation(p, lines, rekeyCmd)
	case rec.Run != nil:
		out.Class, out.Next = ClassPending, "`"+rekeyCmd+"` (finishes the last rotation)"
	case slices.ContainsFunc(out.Versions, func(v Version) bool { return v.InFile && len(out.unchecked(v)) > 0 }):
		out.Next = "nothing to run; this command cannot tell whether every stored value above opens"
	}
	return out
}

// stopped reports whether run is a rotation of this file that did not reach its end: its number is the newest one, or the one
// it was about to add. A record of another number belongs to a file that was since replaced.
func stopped(run *Run, newest uint16) bool {
	return run != nil && !run.Ended && (run.To == newest || uint32(run.To) == uint32(newest)+1)
}

// unchecked are the columns of a version whose values nothing has tried to open.
func (d Domain) unchecked(v Version) []string {
	var out []string
	for _, c := range v.Rows {
		if !d.proven || !opensColumn(c.Column) {
			out = append(out, c.Column)
		}
	}
	return out
}

// older reports whether the key file holds a line below the newest.
func (d Domain) older() bool {
	return slices.ContainsFunc(d.Versions, func(v Version) bool { return v.InFile && !v.Newest })
}

// recreateAdvice is how the containers of a domain are started again on a key file that was changed by hand.
func recreateAdvice(p Profile) string {
	cmds := make([]string, len(p.Services))
	for i, s := range p.Services {
		cmds[i] = "`sudo sh /opt/ctrlz/current/scripts/host-compose.sh key-recreate " + s + "`"
	}
	return "start the containers that read it again: " + strings.Join(cmds, " and ")
}

// missingAdvice is the next step for numbers that rows name and the key file does not hold. A loss that declare-lost recorded
// and that changed nothing stored is not asked for again: what is left is up to others.
func missingAdvice(p Profile, missing []uint16, recorded map[uint16]time.Time) string {
	if p.Lost == LostRefused {
		return "reset each admin's authenticator: `sudo ctrlz admin reset-totp --user NAME`"
	}
	var said []uint16
	for _, n := range missing {
		if _, ok := recorded[n]; ok {
			said = append(said, n)
			continue
		}
		// No command starts a container again for a line that was put back by hand, so the step is said here.
		out := fmt.Sprintf("put the line of key %d back from a backup and then %s; or give it up: `sudo ctrlz keys declare-lost %s --key-number %d`", n, recreateAdvice(p), p.Domain, n)
		switch p.Lost {
		case LostAdmin:
			out += ", then enter the credentials on the SMS page again and confirm them"
		case LostNote:
			out += ", which changes nothing stored: " + ownersAdvice(p.Domain)
		}
		return out
	}
	// The date is said because a number can be made again and lost again, and that is a loss of its own.
	return fmt.Sprintf("the loss of key %s is recorded (%s). %s", list(said), recorded[said[0]].UTC().Format(time.DateOnly), ownersAdvice(p.Domain))
}

// ownersAdvice is what ends the rows of a lost key that no command changes.
func ownersAdvice(domain string) string {
	switch domain {
	case keyring.DomainDOHToken:
		return "the values stay until each owner rotates the Resolver of the Endpoint and makes a New link"
	case keyring.DomainAuthMAC:
		return "the claim links stay until their owners make a New link"
	case keyring.DomainOTPDelivery:
		return "the queued codes are not sent and users ask for a new code"
	}
	return "there is nothing stored to repair"
}

// shutAdvice is what ends values that name a key in the file which does not open them.
func shutAdvice(p Profile, n uint16) string {
	out := fmt.Sprintf("the key in kek_%s does not open values that name number %d: put the right line back from a backup of the secrets and then %s; or give them up: ", p.Domain, n, recreateAdvice(p))
	switch p.Lost {
	case LostRefused:
		return out + "`sudo ctrlz admin reset-totp --user NAME` for each admin"
	case LostAdmin:
		return out + fmt.Sprintf("`sudo ctrlz keys declare-lost %s --key-number %d`, then enter the credentials on the SMS page again and confirm them", p.Domain, n)
	}
	return out + fmt.Sprintf("`sudo ctrlz keys declare-lost %s --key-number %d`", p.Domain, n)
}

// nextRotation is the one next step of a domain with older lines in its file.
func nextRotation(p Profile, lines []Line, cmd string) string {
	if p.Rewrap != RewrapNone && len(numbersOf(lines, HeldByRows)) > 0 {
		return "`" + cmd + "` (re-encrypts the values under the older keys)"
	}
	if free := numbersOf(lines, Free); len(free) > 0 {
		return "`" + cmd + "` (removes key " + list(free) + ")"
	}
	if len(numbersOf(lines, HeldByRows)) > 0 {
		return rowsAdvice(p.Domain, cmd)
	}
	// Every wait has started here: a run has started the services on the newest key, which is when each older one began.
	var until time.Time
	for _, l := range lines {
		if l.Until.After(until) {
			until = l.Until
		}
	}
	return "`" + cmd + "` on or after " + day(until)
}

// Class is the worst class of the report. A value that is known to be unreadable, and a key file that is missing or damaged,
// are said over a domain that could not be checked, the database being down included.
func (r Report) Class() Class {
	var c Class
	var unknown bool
	for _, d := range r.Domains {
		if d.Class == ClassUnknown {
			unknown = true
			continue
		}
		c = max(c, d.Class)
	}
	if (unknown || r.RowsErr != nil) && c != ClassMissing {
		return ClassUnknown
	}
	return c
}

// Write prints the report. It holds key numbers, dates and counts over the whole installation: no key and no tenant's data.
func (r Report) Write(out io.Writer) {
	if r.RowsErr != nil {
		fmt.Fprintf(out, "the database could not be read, so what names each key is not known: %v\n", r.RowsErr)
	}
	for _, d := range r.Domains {
		fmt.Fprintln(out, d.Name)
		if d.Reserved {
			fmt.Fprintln(out, "  reserved: nothing reads this key yet")
			continue
		}
		switch {
		case errors.Is(d.File, os.ErrNotExist):
			fmt.Fprintln(out, "  the key file is MISSING")
		case d.File != nil:
			fmt.Fprintf(out, "  the key file cannot be read: %v\n", d.File)
		}
		for _, v := range d.Versions {
			fmt.Fprintf(out, "  key %d: %s\n", v.N, r.version(d, v))
		}
		next := d.Next
		if next == "" {
			next = "nothing to do"
		}
		fmt.Fprintf(out, "  next: %s\n", next)
	}
}

func (r Report) version(d Domain, v Version) string {
	var parts []string
	switch {
	case v.Void:
		parts = append(parts, "removed from the key file; the claim links made under it answer 404 until their owners make a New link (if it was not removed on purpose, put the line back from a backup of the secrets)")
	case !v.InFile:
		parts = append(parts, "MISSING from the key file")
	// Where an older line is beside it, the services that were not started since still seal and tag under that one.
	case v.Newest && v.Since.IsZero() && d.older():
		parts = append(parts, "the newest key; the services may not have it yet and still use an older one")
	case v.Newest:
		parts = append(parts, "encrypts new values")
	default:
		parts = append(parts, "older")
	}
	switch {
	case !v.Since.IsZero():
		parts = append(parts, fmt.Sprintf("in use since %s (%d days)", v.Since.UTC().Format(time.DateOnly), days(r.Now.Sub(v.Since))))
	case v.Newest && !d.Written.IsZero():
		parts = append(parts, fmt.Sprintf("age not recorded; the key file was written %d days ago", days(r.Now.Sub(d.Written))))
	case v.InFile:
		parts = append(parts, "age not recorded")
	}
	if r.RowsErr == nil {
		var total int64
		var cols []string
		for _, c := range v.Rows {
			total += c.N
			cols = append(cols, fmt.Sprintf("%s %d", c.Column, c.N))
		}
		if total > 0 {
			parts = append(parts, fmt.Sprintf("%d stored values name it (%s)", total, strings.Join(cols, ", ")))
		} else if v.InFile {
			parts = append(parts, "no stored value names it")
		}
		if v.InFile && total > 0 {
			switch shut := d.unchecked(v); {
			case v.Unopened > 0:
				parts = append(parts, fmt.Sprintf("%d of them do NOT open with this key", v.Unopened))
			case len(shut) > 0:
				parts = append(parts, "not checked whether these open: "+strings.Join(shut, ", "))
			default:
				parts = append(parts, "all open")
			}
		}
		if v.InFile && !v.Newest {
			switch {
			case total > 0 && d.rewrap != RewrapNone:
				parts = append(parts, "waits for a rewrap")
			case v.Line.Hold == Free:
				parts = append(parts, "free to be removed")
			case v.Line.Hold == HeldByTime && !v.Line.Until.IsZero():
				parts = append(parts, "values no table counts may use it until "+day(v.Line.Until))
			case v.Line.Hold == HeldByTime:
				parts = append(parts, "the wait to remove it has not started")
			}
		}
	}
	return strings.Join(parts, "; ")
}

func days(d time.Duration) int { return max(0, int(d/(24*time.Hour))) }

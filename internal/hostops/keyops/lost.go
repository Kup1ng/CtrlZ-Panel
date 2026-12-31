package keyops

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

// Loss is one key number about to be given up, with what goes with it.
type Loss struct {
	Domain string
	Number uint16
	How    Lost
	// Plan is what the operator reads before typing the confirmation: what becomes unreadable and what must be done after.
	Plan []string
	// Phrase is what the operator types to go on. It names the domain and the number, so an answer to another question, or a
	// blind `yes`, does not give a key up.
	Phrase string
	// Finished is set when an earlier run of this loss had cleared everything and was stopped before it could say so: there is
	// nothing to confirm, only its mark to take away.
	Finished bool
}

// PlanLoss judges whether key number of domain may be given up (AUTH 8.5), and says what that costs. It changes nothing.
//
// A key that is there and works is never given up. For a key the file holds, only the containers that hold it can tell whether it
// opens what names it, so for user_totp and sms_cred the container command proves it value by value and refuses when all open.
// A key that no table counts and that is in the file is in use, and the way to end it is `rekey`.
func PlanLoss(ctx context.Context, w World, domain string, number uint16) (Loss, error) {
	p, ok := ProfileOf(domain)
	if !ok {
		return Loss{}, refuse("unknown key domain %q", domain)
	}
	if domain == keyring.DomainCertWrap {
		return Loss{}, refuse("%s: %v", domain, ErrReserved)
	}
	if number == 0 {
		return Loss{}, refuse("key numbers start at 1")
	}
	var numbers []uint16
	text, _, err := w.KeyFile(domain)
	noFile := errors.Is(err, os.ErrNotExist)
	switch {
	case noFile:
	case err != nil:
		return Loss{}, refuse("kek_%s cannot be read: %v", domain, err)
	default:
		numbers, err = keyring.FileNumbers(domain, text.Reveal())
		text.Wipe()
		if err != nil {
			return Loss{}, refuse("kek_%s is not a key file, repair it first: %v", domain, err)
		}
	}
	rows, err := w.Rows(ctx)
	if err != nil {
		return Loss{}, refuse("the database cannot be read, so it cannot be told what would be lost (is the stack up?): %v", err)
	}
	present := slices.Contains(numbers, number)
	count := rows.Under(domain, number)
	l := Loss{Domain: domain, Number: number, How: p.Lost, Phrase: "lose " + domain + " " + strconv.Itoa(int(number))}
	if p.Lost == LostKeytool && count == 0 {
		rec, err := w.Record(domain)
		if err != nil {
			return Loss{}, refuse("the record of an earlier run cannot be read: %v", err)
		}
		if rec.Lost == number {
			l.Finished = true
			return l, nil
		}
	}
	switch p.Lost {
	case LostRefused:
		return Loss{}, refuse("an admin's authenticator is not given up here: reset it with `sudo ctrlz admin reset-totp --user NAME` (%d admin accounts have a secret under key %d)", count, number)
	case LostKeytool, LostAdmin:
		switch {
		case noFile:
			return Loss{}, refuse("the container that proves what is lost needs a key file: put kek_%s back first (`keys derive` writes a missing one from kek_root)", domain)
		case present && count == 0:
			return Loss{}, refuse("key %d is in kek_%s and no stored value names it: nothing is lost", number, domain)
		case count == 0:
			return Loss{}, refuse("no stored value names key %d of %s: there is nothing to give up", number, domain)
		}
	default:
		switch {
		case present:
			return Loss{}, refuse("key %d is in kek_%s and the containers use it: it is not lost. To end it, `sudo ctrlz rekey %s`", number, domain, domain)
		case domain == keyring.DomainDOHToken && count == 0:
			return Loss{}, refuse("no stored value names key %d of %s: there is nothing to give up", number, domain)
		case len(numbers) > 0 && number > numbers[len(numbers)-1] && count == 0:
			return Loss{}, refuse("kek_%s has never held a key %d", domain, number)
		case len(numbers) > 0 && number < numbers[len(numbers)-1] && count == 0:
			// A rotation takes older lines out. Writing that one down as lost would put a loss that never was in the audit chain.
			return Loss{}, refuse("kek_%s holds key %d now, so key %d was removed by a rotation and is not lost (if the line was taken out by hand, put it back from a backup of the secrets)", domain, numbers[len(numbers)-1], number)
		}
	}
	if p.Lost == LostKeytool || p.Lost == LostAdmin {
		if err := probe(ctx, w); err != nil {
			return Loss{}, err
		}
	}
	l.Plan = lossPlan(p, number, present, rows.Columns(domain, number))
	if p.Lost == LostNote {
		// Said and not refused: a key with this number can have been made again and lost again. A record that cannot be read
		// must not stop the declaration, whose proof is the audit chain.
		if rec, err := w.Record(domain); err == nil {
			if at, ok := rec.Recorded[number]; ok {
				l.Plan = append(l.Plan, fmt.Sprintf("a loss of this number was already recorded on %s: go on only if a key %d was made again since and is lost too", at.UTC().Format(time.DateOnly), number))
			}
		}
	}
	return l, nil
}

func lossPlan(p Profile, number uint16, present bool, cols []ColumnCount) []string {
	out := []string{fmt.Sprintf("give up key %d of %s. This cannot be undone.", number, p.Domain),
		"A key is derived again from the kek_root it came from, and the backup of the secrets holds the key files: give it up only when both are gone."}
	var total int64
	for _, c := range cols {
		total += c.N
		out = append(out, fmt.Sprintf("  %s: %d values name key %d", c.Column, c.N, number))
	}
	which := "they cannot be opened again"
	if present {
		which = "those the key in place cannot open are lost, the others are left alone"
	}
	if total > 0 {
		out = append(out, "what is lost: "+which)
	}
	switch p.Domain {
	case keyring.DomainUserTOTP:
		out = append(out,
			"the authenticator of those user accounts is switched off; each signs in with the password (recovery codes keep working) and sets it up again",
			"what you do: tell those users; each one also gets a notice in the panel")
	case keyring.DomainSMSCred:
		out = append(out,
			"those gateway credentials and queued messages cannot be sent: SMS stops until the credentials are entered again; a waiting unconfirmed pair is discarded",
			"what you do, in this order: enter the credentials on the SMS page, `sudo ctrlz admin sms pending`, `sudo ctrlz admin sms confirm`, and only then `sudo ctrlz rekey sms_cred`, which cannot re-encrypt a credential that does not open")
	case keyring.DomainDOHToken:
		out = append(out,
			"the DoH token and the claim link of those Endpoints: their resolver address, generators, share links and Apple profiles answer an error",
			"what you do: each owner rotates the Resolver of the Endpoint and makes a New link")
	case keyring.DomainOTPDelivery:
		out = append(out, "queued codes are not sent; users ask for a new code")
	default:
		for _, e := range removalEffects(p.Domain) {
			out = append(out, "  "+e)
		}
		if p.Domain == keyring.DomainAuthMAC && total > 0 {
			out = append(out, "what you do: the owners of those Endpoints make a New link and open it from each network again")
		}
	}
	return append(out, "no node identity, certificate, password or passkey depends on this key")
}

// GiveUp carries out a loss: for user_totp and sms_cred the container command, which writes its audit rows in the transaction of
// each change, and for the rest the audit row, which is all there is to do. A user_totp run that stopped half way has changed
// whole tenants only; the record marks it, and running it again clears the rest. A Refusal means that nothing was changed.
func GiveUp(ctx context.Context, w World, l Loss, out io.Writer) error {
	if l.Finished {
		rec, err := w.Record(l.Domain)
		if err != nil {
			return refuse("the record of an earlier run cannot be read: %v", err)
		}
		rec.Lost = 0
		if err := w.SaveRecord(l.Domain, rec); err != nil {
			return refuse("the record of this run cannot be written: %v", err)
		}
		fmt.Fprintf(out, "the earlier run had finished: no stored value names key %d of %s. Nothing is left to do\n", l.Number, l.Domain)
		return nil
	}
	if l.How == LostNote {
		if err := w.Note(ctx, "key.declared_lost", l.Domain, l.Number); err != nil {
			return refuse("nothing was recorded (is the admin container up?): %v", err)
		}
		fmt.Fprintf(out, "recorded: key %d of %s is lost. Nothing stored is changed: %s\n", l.Number, l.Domain, ownersAdvice(l.Domain))
		// The loss is in the audit chain already, so a note that cannot be written costs only the wording of `keys status`.
		if err := markRecorded(w, l); err != nil {
			fmt.Fprintf(out, "the host's note of this could not be written, so `sudo ctrlz keys status` may ask for the declaration again (do not repeat it): %v\n", err)
		}
		return nil
	}
	rec, err := w.Record(l.Domain)
	if err != nil {
		return refuse("the record of an earlier run cannot be read: %v", err)
	}
	before, err := w.Rows(ctx)
	if err != nil {
		return refuse("the database cannot be read: %v", err)
	}
	if l.How == LostKeytool {
		rec.Lost = l.Number
		if err := w.SaveRecord(l.Domain, rec); err != nil {
			return refuse("the record of this run cannot be written: %v", err)
		}
	}
	runErr := w.GiveUp(ctx, l.Domain, l.How, l.Number)
	after, err := w.Rows(ctx)
	// The mark stays only over a run that changed some rows and did not end well, and over one whose outcome cannot be read.
	if l.How == LostKeytool && (runErr == nil || (err == nil && after.Under(l.Domain, l.Number) == before.Under(l.Domain, l.Number))) {
		rec.Lost = 0
		if serr := w.SaveRecord(l.Domain, rec); serr != nil && runErr == nil {
			return serr
		}
	}
	if runErr != nil {
		if err == nil && after.Under(l.Domain, l.Number) == before.Under(l.Domain, l.Number) {
			return refuse("the container command refused or failed and no stored value changed; see its line above: %v", runErr)
		}
		return fmt.Errorf("the container command did not finish. Running this again is safe: %w", runErr)
	}
	if err != nil {
		return nil
	}
	if left := after.Under(l.Domain, l.Number); left > 0 {
		if l.How == LostAdmin {
			// The command discards only the pairs that wait for a confirmation: an active credential that does not open stays
			// in its row until a new one is confirmed over it.
			fmt.Fprintf(out, "%d stored values still name key %d. A gateway credential among them that did not open is NOT cleared: enter it again on the SMS page and confirm it (`sudo ctrlz admin sms pending`, then `sudo ctrlz admin sms confirm`), and only then run `sudo ctrlz rekey %s`\n", left, l.Number, l.Domain)
			return nil
		}
		fmt.Fprintf(out, "%d stored values still name key %d: they open under the key in place and need nothing, and `sudo ctrlz rekey %s` moves them on\n", left, l.Number, l.Domain)
	}
	return nil
}

// markRecorded notes on the host that the loss of l is in the audit chain.
func markRecorded(w World, l Loss) error {
	rec, err := w.Record(l.Domain)
	if err != nil {
		return err
	}
	if rec.Recorded == nil {
		rec.Recorded = map[uint16]time.Time{}
	}
	rec.Recorded[l.Number] = w.Now().UTC()
	return w.SaveRecord(l.Domain, rec)
}

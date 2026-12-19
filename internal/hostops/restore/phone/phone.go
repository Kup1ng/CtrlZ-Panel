// Package phone is `ctrlz-host restore phone TENANT` (p7-admin-ops 9.7): a restore that finds an account whose phone number changed after the
// point keeps the older number aside in restore_phones and leaves the account suspended, because neither number is known to be the owner's
// (the older may be a stolen SIM, the newer a thief's). Once the person is known, this command settles it, once: the operator picks the
// number, the account's sessions end, the kept numbers go, and one `user.phone_settled` row records the choice and no number.
package phone

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"github.com/google/uuid"
)

// Host is the live database and the audit note.
type Host interface {
	// Live runs a script in the live database as the superuser and returns what it printed.
	Live(ctx context.Context, script string) (string, error)
	// Note writes `user.phone_settled` to the audit chain.
	Note(ctx context.Context, fields map[string]string) error
}

// e164 is the shape the users table accepts; a text that does not match never becomes part of a statement.
var e164 = regexp.MustCompile(`^\+[1-9][0-9]{7,14}$`)

// Mask shows the country part and the last two digits: enough for the operator to tell the numbers apart, and no number that a log or a
// terminal history could hand to anyone.
func Mask(n string) string {
	if len(n) < 8 {
		return "+***"
	}
	return n[:4] + strings.Repeat("*", len(n)-6) + n[len(n)-2:]
}

type account struct {
	user  uuid.UUID
	phone string
	kept  []string
}

func list(ctx context.Context, h Host, tenant uuid.UUID) ([]account, error) {
	out, err := h.Live(ctx, fmt.Sprintf(
		"SELECT 'user|' || u.id || '|' || u.phone_e164 FROM ctrlz.users u WHERE u.tenant_id = '%[1]s' AND EXISTS (SELECT 1 FROM ctrlz.restore_phones r WHERE r.tenant_id = u.tenant_id AND r.user_id = u.id) ORDER BY u.id;\n"+
			"SELECT 'kept|' || r.user_id || '|' || r.phone_e164 FROM ctrlz.restore_phones r WHERE r.tenant_id = '%[1]s' ORDER BY r.user_id, r.phone_e164;\n", tenant))
	if err != nil {
		return nil, err
	}
	var accs []account
	idx := map[uuid.UUID]int{}
	for _, ln := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(ln), "|")
		if len(f) != 3 {
			continue
		}
		id, err := uuid.Parse(f[1])
		if err != nil || !e164.MatchString(f[2]) {
			return nil, errors.New("the database returned a row that is no user and number")
		}
		switch f[0] {
		case "user":
			idx[id] = len(accs)
			accs = append(accs, account{user: id, phone: f[2]})
		case "kept":
			if i, ok := idx[id]; ok {
				accs[i].kept = append(accs[i].kept, f[2])
			}
		}
	}
	return accs, nil
}

// Settle asks for each account of the tenant that has kept numbers. The tenant stays suspended: an admin activates it afterwards, which the
// database allows once no row of restore_phones is left.
func Settle(ctx context.Context, h Host, tenant uuid.UUID, in io.Reader, out io.Writer) error {
	if tenant == uuid.Nil {
		return errors.New("restore phone: no tenant")
	}
	accs, err := list(ctx, h, tenant)
	if err != nil {
		return fmt.Errorf("restore phone: %w", err)
	}
	if len(accs) == 0 {
		fmt.Fprintln(out, "this tenant has no number to settle")
		return nil
	}
	rd := bufio.NewReader(in)
	for _, a := range accs {
		fmt.Fprintf(out, "account %s\n  0  keep the account's number %s\n", a.user, Mask(a.phone))
		for i, k := range a.kept {
			fmt.Fprintf(out, "  %d  put %s in its place\n", i+1, Mask(k))
		}
		fmt.Fprint(out, "choose a number: ")
		line, err := rd.ReadString('\n')
		if err != nil && line == "" {
			return errors.New("restore phone: no answer was given")
		}
		n, err := strconv.Atoi(strings.TrimSpace(line))
		if err != nil || n < 0 || n > len(a.kept) {
			return errors.New("restore phone: the answer is one of the numbers listed; nothing was changed")
		}
		if err := apply(ctx, h, tenant, a, n); err != nil {
			return err
		}
		fmt.Fprintf(out, "settled; the tenant stays suspended until an admin activates it\n")
	}
	return nil
}

// apply writes the audit row first, then changes the account in one transaction: the number (when another was chosen), the end of the
// user's sessions and refresh tokens, and the removal of the kept numbers.
func apply(ctx context.Context, h Host, tenant uuid.UUID, a account, n int) error {
	choice := "kept"
	var chosen string
	if n > 0 {
		choice, chosen = "changed", a.kept[n-1]
		if !e164.MatchString(chosen) {
			return errors.New("restore phone: the number is not in the form the database accepts")
		}
		// A number that another account has is refused (9.7): the unique key would refuse it too, and the operator is told which case it is.
		out, err := h.Live(ctx, fmt.Sprintf("SELECT 'taken|' || count(*) FROM ctrlz.users WHERE phone_e164 = '%s' AND NOT (tenant_id = '%s' AND id = '%s');\n", chosen, tenant, a.user))
		if err != nil {
			return fmt.Errorf("restore phone: %w", err)
		}
		if !strings.Contains(out, "taken|0") {
			return errors.New("restore phone: another account has that number; nothing was changed")
		}
	}
	if err := h.Note(ctx, map[string]string{"tenant": tenant.String(), "choice": choice}); err != nil {
		return fmt.Errorf("restore phone: the audit row was not written, so nothing was changed: %w", err)
	}
	var b strings.Builder
	b.WriteString("BEGIN;\n")
	if chosen != "" {
		// The number must still be one of the kept ones: the check and the change are one statement.
		fmt.Fprintf(&b, "DO $x$ BEGIN UPDATE ctrlz.users u SET phone_e164 = '%[1]s' WHERE u.tenant_id = '%[2]s' AND u.id = '%[3]s' "+
			"AND EXISTS (SELECT 1 FROM ctrlz.restore_phones r WHERE r.tenant_id = u.tenant_id AND r.user_id = u.id AND r.phone_e164 = '%[1]s'); "+
			"IF NOT FOUND THEN RAISE EXCEPTION 'restore phone: the number is no longer one of the kept ones'; END IF; END $x$;\n", chosen, tenant, a.user)
	}
	fmt.Fprintf(&b, "DELETE FROM ctrlz.sessions WHERE tenant_id = '%s' AND user_id = '%s';\n", tenant, a.user)
	fmt.Fprintf(&b, "DELETE FROM ctrlz.refresh_tokens WHERE tenant_id = '%s' AND user_id = '%s';\n", tenant, a.user)
	fmt.Fprintf(&b, "DELETE FROM ctrlz.restore_phones WHERE tenant_id = '%s' AND user_id = '%s';\n", tenant, a.user)
	b.WriteString("COMMIT;\n")
	if _, err := h.Live(ctx, b.String()); err != nil {
		return fmt.Errorf("restore phone: the change failed and was rolled back: %w", err)
	}
	return nil
}

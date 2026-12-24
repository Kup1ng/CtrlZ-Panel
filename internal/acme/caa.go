package acme

import (
	"context"
	"errors"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The CAA check of 5.6. The panel and admin hosts lie outside the delegated zone, and the nodes are the name servers of the
// zone, so an `_acme-challenge` CNAME into the zone would let a thief of one node pass the validation of those hosts at any
// CA. CAA binds the host to our own ACME account, outside the nodes' reach, so no order of a host is made, and the page shows
// no CNAME, until exactly the two records of 5.6 are seen.

// CAARecord is one record of a CAA set.
type CAARecord struct {
	Flag  uint8
	Tag   string
	Value string
}

// ErrNoAnswer is what a CAAResolver returns when the query was not answered: a timeout, a SERVFAIL, no resolver. It is not
// a statement about the records, so it changes nothing and holds the order (5.6).
var ErrNoAnswer = errors.New("acme: the CAA query got no answer")

// CAAResolver asks the container's resolver for the CAA set of a host. It is the one DNS query of this package besides the
// name resolution of 6.5 (caadns.go is the real one).
type CAAResolver interface {
	LookupCAA(ctx context.Context, host string) ([]CAARecord, error)
}

// caaBinds says the set is exactly the two records of 5.6 for the account:
//
//	CAA 0 issue "letsencrypt.org; validationmethods=dns-01; accounturi=<kid_url>"
//	CAA 0 issuewild ";"
//
// and no other CAA record. Tags compare without case, the parameters in any order and with any spaces; a record with a
// flag set, a second issue record, another parameter or another CA name does not bind.
func caaBinds(set []CAARecord, kidURL string) bool {
	if kidURL == "" || len(set) != 2 {
		return false
	}
	var issue, wild *CAARecord
	for i := range set {
		r := &set[i]
		if r.Flag != 0 {
			return false
		}
		switch strings.ToLower(r.Tag) {
		case "issue":
			if issue != nil {
				return false
			}
			issue = r
		case "issuewild":
			if wild != nil {
				return false
			}
			wild = r
		default:
			return false
		}
	}
	if issue == nil || wild == nil || strings.TrimSpace(wild.Value) != ";" {
		return false
	}
	parts := strings.Split(issue.Value, ";")
	if strings.TrimSpace(parts[0]) != "letsencrypt.org" {
		return false
	}
	got := map[string]string{}
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return false
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if _, dup := got[k]; dup {
			return false
		}
		got[k] = v
	}
	return len(got) == 2 && got["validationmethods"] == "dns-01" && got["accounturi"] == kidURL
}

// caaState is the result of one look at a host's CAA set.
type caaState uint8

const (
	caaNoAnswer caaState = iota
	caaBound
	caaMissing
)

// caaAskable says a CAA query can be sent at all: a ready letsencrypt account and a resolver.
func (i *Issuer) caaAskable(accounts []Account) bool {
	a, ok := accountOf(accounts, LetsEncrypt)
	return ok && a.State == AccountReady && i.cfg.CAA != nil
}

// lookupCAA asks for the set of a host and judges it against the letsencrypt account.
func (i *Issuer) lookupCAA(ctx context.Context, host string, accounts []Account) caaState {
	a, ok := accountOf(accounts, LetsEncrypt)
	if !ok || a.State != AccountReady || i.cfg.CAA == nil || host == "" {
		return caaNoAnswer
	}
	set, err := i.cfg.CAA.LookupCAA(ctx, host)
	if err != nil {
		return caaNoAnswer
	}
	if caaBinds(set, a.KidURL) {
		return caaBound
	}
	return caaMissing
}

// lookupCAAAll judges every host of a certificate. The set is bound only when each host is, since CAA is what keeps a stolen node
// from getting a certificate of any one of them (5.6). A host that answered without the set settles it, whatever another did not
// answer.
func (i *Issuer) lookupCAAAll(ctx context.Context, hosts []string, accounts []Account) caaState {
	out := caaBound
	for _, h := range hosts {
		switch i.lookupCAA(ctx, h, accounts) {
		case caaMissing:
			return caaMissing
		case caaNoAnswer:
			out = caaNoAnswer
		}
	}
	return out
}

// caaLook is the last CAA question about a host: when, and about what (certcheck.CAASubject).
type caaLook struct {
	at time.Time
	of string
}

// checkCAA runs the cadence of 5.6: every 5 minutes until seen, then hourly, once the letsencrypt account is ready. It writes
// caa_*_seen_at with what it looked at; a set that was seen and is gone clears it, stops the orders of that host and raises
// caa_missing when the automatic certificate is on. A sighting of other names or another account is cleared first, and the new
// ones are asked about at once.
func (i *Issuer) checkCAA(ctx context.Context, st Settings) error {
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	le, _ := accountOf(accounts, LetsEncrypt)
	now := i.now()
	var errs []error
	for _, k := range []certcheck.Kind{certcheck.Panel, certcheck.Admin} {
		seen, seenFor, auto := st.CAAPanelSeen, st.CAAPanelFor, st.AutoPanel
		if k == certcheck.Admin {
			seen, seenFor, auto = st.CAAAdminSeen, st.CAAAdminFor, st.AutoAdmin
		}
		host := d.Host(k)
		subject := certcheck.CAASubject(k, host, le.KidURL)
		// A sighting made for other names or another account says nothing about these (5.6). It goes before anything is asked,
		// so a query with no answer leaves it gone. It is judged on the stored value, so a restart does not forget it.
		if seen != nil && (subject == "" || seenFor != subject) {
			if err := i.cfg.Store.SetCAASeen(ctx, k, nil, ""); err != nil {
				errs = append(errs, err)
				continue
			}
			seen = nil
		}
		if host == "" {
			continue
		}
		every := CAAUntilSeen
		if seen != nil {
			every = CAAAfterSeen
		}
		// The cadence spaces questions about the same thing. New names or a new account have not been asked about.
		if last, ok := i.lastCAA[k]; ok && last.of == subject && now.Sub(last.at) < every {
			continue
		}
		if !i.caaAskable(accounts) {
			continue // nothing is asked, so nothing is spaced: the first query goes out once the account is ready
		}
		// The time is recorded before the query, so one with no answer counts too, and one whose answer panics the reader. Each
		// try walks every pinned server with its own timeout, so asking again on the next 5 s Tick would hold the whole Tick
		// for seconds while the resolver is down. A no-answer changes nothing else (5.6) and waits for the same cadence.
		i.lastCAA[k] = caaLook{at: now, of: subject}
		state := i.lookupCAAAll(ctx, certcheck.HostNames(k, host), accounts)
		if state == caaNoAnswer {
			continue
		}
		switch state {
		case caaBound:
			errs = append(errs, i.cfg.Store.SetCAASeen(ctx, k, &now, subject), i.cfg.Store.Close(ctx, AlertCAAMissing, string(k)))
		case caaMissing:
			if seen != nil {
				errs = append(errs, i.cfg.Store.SetCAASeen(ctx, k, nil, ""))
			}
			if auto {
				errs = append(errs, i.cfg.Store.Raise(ctx, "critical", AlertCAAMissing, string(k), map[string]string{"key": string(k), "code": string(CodeCAAMissing)}))
			}
		}
	}
	return errors.Join(errs...)
}

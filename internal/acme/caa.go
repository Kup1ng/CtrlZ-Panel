package acme

import (
	"context"
	"errors"
	"strings"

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

// checkCAA runs the cadence of 5.6: every 5 minutes until seen, then hourly, once the letsencrypt account is ready. It writes
// caa_*_seen_at; a set that was seen and is gone clears it, stops the orders of that host and raises caa_missing when the
// automatic certificate is on.
func (i *Issuer) checkCAA(ctx context.Context, st Settings) error {
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	now := i.now()
	var errs []error
	for _, k := range []certcheck.Kind{certcheck.Panel, certcheck.Admin} {
		seen, auto := st.CAAPanelSeen, st.AutoPanel
		if k == certcheck.Admin {
			seen, auto = st.CAAAdminSeen, st.AutoAdmin
		}
		host := d.Host(k)
		if host == "" {
			continue
		}
		every := CAAUntilSeen
		if seen != nil {
			every = CAAAfterSeen
		}
		if last, ok := i.lastCAA[k]; ok && now.Sub(last) < every {
			continue
		}
		if !i.caaAskable(accounts) {
			continue // nothing is asked, so nothing is spaced: the first query goes out once the account is ready
		}
		// The time is recorded before the query, so one with no answer counts too, and one whose answer panics the reader. Each
		// try walks every pinned server with its own timeout, so asking again on the next 5 s Tick would hold the whole Tick
		// for seconds while the resolver is down. A no-answer changes nothing else (5.6) and waits for the same cadence.
		i.lastCAA[k] = now
		state := i.lookupCAA(ctx, host, accounts)
		if state == caaNoAnswer {
			continue
		}
		switch state {
		case caaBound:
			errs = append(errs, i.cfg.Store.SetCAASeen(ctx, k, &now), i.cfg.Store.Close(ctx, AlertCAAMissing, string(k)))
		case caaMissing:
			if seen != nil {
				errs = append(errs, i.cfg.Store.SetCAASeen(ctx, k, nil))
			}
			if auto {
				errs = append(errs, i.cfg.Store.Raise(ctx, "critical", AlertCAAMissing, string(k), map[string]string{"key": string(k), "code": string(CodeCAAMissing)}))
			}
		}
	}
	return errors.Join(errs...)
}

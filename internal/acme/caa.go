package acme

import (
	"context"
	"errors"
	"slices"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// The records of the three public hosts (5.6, 5.11 items 1 and 2). The panel, claim and admin hosts lie outside the delegated zone, and the nodes are
// the name servers of the zone, so an `_acme-challenge` CNAME into the zone would let a thief of one node pass the validation of those hosts at any CA.
// CAA binds each host to our own ACME account, outside the nodes' reach, so no order of a host is made, and the page shows no CNAME, until exactly the
// two records of 5.6 are seen. The CNAME is looked up as well: without it the CA's validation fails, which pauses the set for hours.

// CAARecord is one record of a CAA set.
type CAARecord struct {
	Flag  uint8
	Tag   string
	Value string
}

// ErrNoAnswer is what a CAAResolver returns when the query was not answered: a timeout, a SERVFAIL, no resolver. It is not
// a statement about the records, so it changes nothing and holds the order (5.6).
var ErrNoAnswer = errors.New("acme: the CAA query got no answer")

// CAAResolver asks the container's resolver for the records of 5.6. They are the DNS queries of this package besides the
// name resolution of 6.5 (caadns.go is the real one).
type CAAResolver interface {
	LookupCAA(ctx context.Context, host string) ([]CAARecord, error)
	// LookupCNAME is the target of the CNAME record at name, "" when the name has none or does not exist. ErrNoAnswer when no server answered.
	LookupCNAME(ctx context.Context, name string) (string, error)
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

// caaUnbound says some CA may issue for a host without naming an account. A set with no issue record leaves every CA free (RFC 8659), and so does an
// issue record that names a CA and carries no accounturi. It is the judgement that needs no account of our own.
func caaUnbound(set []CAARecord) bool {
	issue := false
	for _, r := range set {
		if !strings.EqualFold(r.Tag, "issue") {
			continue
		}
		issue = true
		parts := strings.Split(r.Value, ";")
		if strings.TrimSpace(parts[0]) == "" {
			continue // names no CA: forbids
		}
		if !slices.ContainsFunc(parts[1:], namesAccount) {
			return true
		}
	}
	return !issue
}

// namesAccount says a parameter of an issue record is an accounturi with a value.
func namesAccount(param string) bool {
	k, v, _ := strings.Cut(param, "=")
	return strings.EqualFold(strings.TrimSpace(k), "accounturi") && strings.TrimSpace(v) != ""
}

// caaState is the result of one look at a host's CAA set.
type caaState uint8

const (
	caaNoAnswer caaState = iota
	// caaBound is exactly the two records of 5.6 for the ready account.
	caaBound
	// caaMissing is any other set, judged against the ready account.
	caaMissing
	// caaOpen and caaUnjudged are what can be said without a ready account: the set lets a CA issue without naming an account, or it does not. Neither
	// is ever recorded as a sighting, and neither lets an order through.
	caaOpen
	caaUnjudged
)

// cnameState is the result of one look at the CNAME of a host's challenge name.
type cnameState uint8

const (
	cnameNoAnswer cnameState = iota
	// cnameRight points at `_acme-challenge.<dns zone>`, the name the relay writes to.
	cnameRight
	// cnameOther is a CNAME to any other name. Whoever answers for that name can pass the validation of the host: a node, when it lies in a zone of
	// ours, in the zone of before a change (whose delegation may still name the nodes) or one hop further on. So the zones that serve now are no test
	// of who can answer, and they are not asked.
	cnameOther
	cnameNone
)

// stands says there is a CNAME at all, which is what lets somebody else answer for the host.
func (s cnameState) stands() bool { return s == cnameRight || s == cnameOther }

// readyKid is the address a CAA set is judged against: the kid_url of a ready letsencrypt account, "" without one.
func readyKid(accounts []Account) string {
	if a, ok := accountOf(accounts, LetsEncrypt); ok && a.State == AccountReady {
		return a.KidURL
	}
	return ""
}

// lookupCAA asks for the set of a host and judges it against the account address kid, or without one against none.
func (i *Issuer) lookupCAA(ctx context.Context, host, kid string) caaState {
	if i.cfg.CAA == nil || host == "" {
		return caaNoAnswer
	}
	set, err := i.cfg.CAA.LookupCAA(ctx, host)
	switch {
	case err != nil:
		return caaNoAnswer
	case kid == "" && caaUnbound(set):
		return caaOpen
	case kid == "":
		return caaUnjudged
	case caaBinds(set, kid):
		return caaBound
	}
	return caaMissing
}

// lookupCNAME asks where the challenge name of a host points.
func (i *Issuer) lookupCNAME(ctx context.Context, host string, d Domains) cnameState {
	if i.cfg.CAA == nil || host == "" {
		return cnameNoAnswer
	}
	target, err := i.cfg.CAA.LookupCNAME(ctx, ChallengeFQDN(host))
	if err != nil {
		return cnameNoAnswer
	}
	// Compared as DNS names: no case and no trailing dot.
	target = strings.ToLower(strings.TrimSuffix(target, "."))
	switch {
	case target == "":
		return cnameNone
	case d.CurrentZone != "" && target == ChallengeFQDN(d.CurrentZone):
		return cnameRight
	}
	return cnameOther
}

// recordsAsked is when the records of the hosts of one web kind were last asked for and about what: a new host, a new zone for the CNAMEs to point into
// or a new account is asked at once.
type recordsAsked struct {
	of string
	at time.Time
}

// carried are the sightings that still count for what d names now and the account at kid (Sightings.At), with what they were made for: the start of the
// next write. A kind keeps its CNAME subject while its last look is of these names and this zone, marks or none, so that "not seen, checked then" stays
// true; it keeps its CAA subject only beside a time.
func carried(s Sightings, d Domains, kid string) Sightings {
	out := Sightings{CheckedAt: s.CheckedAt}
	for _, k := range []certcheck.Kind{certcheck.Panel, certcheck.Admin} {
		var made SeenFor
		for _, slot := range slotsOf(k) {
			*out.Seen.Of(slot) = s.At(slot, d, kid)
			if out.Seen.Of(slot).CAA != nil {
				made.CAA = s.For(k).CAA
			}
		}
		if certcheck.Counts(s.For(k).CNAME, certcheck.CNAMESubject(k, d.Host(k), d.CurrentZone)) {
			made.CNAME = s.For(k).CNAME
		}
		out.setFor(k, made)
	}
	return out
}

// checkRecords runs the cadence of 5.6 for the hosts of each web kind: with a ready letsencrypt account every 5 minutes until both records of each host
// are seen, then hourly; without one hourly, only to keep the alarm. It writes what it saw with what it saw it for; a record that was seen and is gone
// takes its sighting with it, which stops the orders of that host, and so does a change of host, zone or account, before anything is asked.
//
// It keeps caa_missing: open while a host's set does not bind and either the automatic certificate is on or a CNAME stands at its challenge name,
// because whoever answers for the target (a thief of a node) could then get a certificate of that host from any CA (5.11 item 2). That danger does not
// wait for an account of ours, and a deactivated or lost account is when the CAA records are most likely to be edited. Without one, only a set that
// lets a CA issue unbound counts, and with the switch on nothing is closed, since "the records are gone" cannot be judged.
func (i *Issuer) checkRecords(ctx context.Context, st Settings) error {
	if i.cfg.CAA == nil {
		return nil
	}
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	// A set is judged against a ready account; a sighting already made stays one of the account it names, ready or not.
	kid := readyKid(accounts)
	le, _ := accountOf(accounts, LetsEncrypt)
	now := i.now()
	next := carried(st.Sightings, d, le.KidURL)
	// What was seen for other names, another zone or another account says nothing about these (5.6). It goes before anything is asked, so a query with
	// no answer leaves it gone. It is judged on the stored value, so a restart does not forget it.
	if next != st.Sightings {
		if err := i.cfg.Store.SaveSightings(ctx, next); err != nil {
			return err
		}
	}
	asked := false
	var errs []error
	for _, k := range []certcheck.Kind{certcheck.Panel, certcheck.Admin} {
		slots := slotsOf(k)
		first := d.SlotHost(slots[0])
		if first == "" {
			continue
		}
		every := CAAAfterSeen
		for _, s := range slots {
			// Without an account nothing can be seen, so there is nothing to hurry for.
			if kid != "" && (next.Seen.Of(s).CAA == nil || next.Seen.Of(s).CNAME == nil) {
				every = CAAUntilSeen
			}
		}
		// The account address too: one that became ready is asked at once, because the set has to name it.
		of := first + " " + d.CurrentZone + " " + kid
		if last, ok := i.lastRecords[k]; ok && last.of == of && now.Sub(last.at) < every {
			continue
		}
		// The time is recorded before the queries, so one with no answer counts too, and one whose answer panics the reader. Each try walks every
		// pinned server with its own timeout, so asking again on the next 5 s Tick would hold the whole Tick for seconds while the resolver is
		// down. A no-answer changes nothing else (5.6) and waits for the same cadence.
		i.lastRecords[k] = recordsAsked{of: of, at: now}
		asked = true
		missing, exposed, answered, looked, bound := false, false, true, false, false
		for _, s := range slots {
			host := d.SlotHost(s)
			caa := i.lookupCAA(ctx, host, kid)
			cname := i.lookupCNAME(ctx, host, d)
			switch caa {
			case caaBound:
				next.Seen.Of(s).CAA = &now
			case caaMissing, caaOpen:
				next.Seen.Of(s).CAA = nil
				missing = missing || caa == caaMissing
				exposed = exposed || cname.stands()
			}
			switch cname {
			case cnameRight:
				next.Seen.Of(s).CNAME, next.Seen.Of(s).OtherCNAME = &now, false
			case cnameOther, cnameNone:
				next.Seen.Of(s).CNAME, next.Seen.Of(s).OtherCNAME = nil, cname == cnameOther
			}
			if caa != caaNoAnswer || cname != cnameNoAnswer {
				next.CheckedAt = &now
			}
			looked = looked || cname != cnameNoAnswer
			bound = bound || next.Seen.Of(s).CAA != nil
			answered = answered && caa != caaNoAnswer && cname != cnameNoAnswer
		}
		made := next.For(k)
		switch {
		case !bound:
			made.CAA = ""
		case kid != "":
			made.CAA = certcheck.CAASubject(k, d.Host(k), kid)
		}
		if looked {
			made.CNAME = certcheck.CNAMESubject(k, d.Host(k), d.CurrentZone)
		}
		next.setFor(k, made)
		auto := st.AutoPanel
		if k == certcheck.Admin {
			auto = st.AutoAdmin
		}
		switch {
		case exposed || auto && missing:
			errs = append(errs, i.cfg.Store.Raise(ctx, "critical", AlertCAAMissing, string(k), map[string]string{"key": string(k), "code": string(CodeCAAMissing)}))
		case answered && (kid != "" || !auto):
			errs = append(errs, i.cfg.Store.Close(ctx, AlertCAAMissing, string(k)))
		}
	}
	if asked {
		errs = append(errs, i.cfg.Store.SaveSightings(ctx, next))
	}
	return errors.Join(errs...)
}

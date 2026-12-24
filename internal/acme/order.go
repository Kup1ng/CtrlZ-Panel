package acme

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// orderTimeout bounds one order from the first call to the last. The waits inside it are Present's 120 s for the nodes and
// the CA's own validation time; the client's 2 minutes bound each call.
const orderTimeout = 20 * time.Minute

// processOrder takes the next order and runs it (5.3). One order at a time: the lease holds one worker, and Tick calls this
// once.
func (i *Issuer) processOrder(ctx context.Context, st Settings) error {
	now := i.now()
	o, ok, err := i.cfg.Store.NextOrder(ctx, now)
	if err != nil || !ok {
		return err
	}
	// Whatever the order comes to, the class row is judged again in this pass.
	i.lastStatus = time.Time{}
	if safego.Run(i.cfg.Log, unitOrder, func() { err = i.processOne(ctx, st, o) }) {
		// The oldest due order is taken first, so one that panics would be taken again at every Tick and stand in front of all
		// the others: it is held. A panic from the CA's order on never comes this far (run).
		err = errors.Join(errPanicked, i.hold(ctx, o, OrderRetry))
	}
	if err != nil {
		// Whatever failed may have left the order in presenting or validating (a store error after the CA issued, say),
		// and NextOrder never returns those. Reading ResetStuck again at the next Tick puts such an order back in the queue
		// at once; it touches nothing else, so a failure that left the order elsewhere costs nothing.
		i.startChecked = false
		// No hold here: an error before the CA was asked costs nothing to try again, and a hold written here would replace
		// the later next_try_at that orderFailed set on a waiting_node order. The hold that matters, after the CA issued,
		// is written by afterIssueFailed together with the mark that outlives a restart.
	}
	return err
}

// hold keeps an order from being taken again before the time. NextOrder skips an order whose next_try_at is ahead, so an
// order that cannot run now (a CAA query without an answer, a closed gate) never stands in front of the others.
func (i *Issuer) hold(ctx context.Context, o Order, d time.Duration) error {
	next := i.now().Add(d)
	return i.cfg.Store.UpdateOrder(ctx, o.ID, OrderUpdate{NextTryAt: &next})
}

func (i *Issuer) processOne(ctx context.Context, st Settings, o Order) error {
	accounts, err := i.cfg.Store.ListAccounts(ctx)
	if err != nil {
		return err
	}
	d, err := i.cfg.Store.Domains(ctx)
	if err != nil {
		return err
	}
	test := o.Purpose == PurposeTest
	ca := st.CA
	if test {
		ca = LetsEncryptStaging // ZeroSSL has no staging, so a test never depends on the chosen CA (5.2)
	}
	if test {
		if !accountReady(accounts, ca) {
			return i.fail(ctx, o, CodeNotReady, "")
		}
	} else if !gateOpen(st, accounts, ca) {
		return i.hold(ctx, o, OrderCheck) // behind a closed gate nothing is a failure: the order waits (5.4)
	}
	if !i.namesWanted(o, d, st) {
		return i.fail(ctx, o, CodeNamesUnwanted, "")
	}
	if !test {
		n, err := i.cfg.Store.ActiveIssuedCount(ctx, o.Kind)
		if err != nil {
			return err
		}
		if n >= MaxActiveIssued {
			return i.fail(ctx, o, CodeSlotsFull, "") // seen before the CA is asked
		}
	}
	if !test && !i.intakeKey(o.Kind).Valid() {
		// Found only after the CA has issued, the missing key would cost a public certificate whose key is thrown away. Not
		// acme_not_ready, which is a queued test without a staging account (5.3): the page explains this one as a key file that
		// is not mounted at the worker.
		return i.fail(ctx, o, CodeIntakeMissing, "")
	}
	if o.Kind != certcheck.Wildcard {
		// Every name of the order, which namesWanted has held to the present hosts (5.11 item 1). A name that answers without the set settles it, whatever
		// another did not answer: CAA is what keeps a stolen node from a certificate of any one of them.
		held := false
		for _, h := range o.Names {
			switch i.lookupCAA(ctx, h, readyKid(accounts)) {
			case caaBound:
			case caaMissing:
				return i.fail(ctx, o, CodeCAAMissing, "")
			default:
				held = true // no answer, or no ready account to judge the set against
			}
		}
		if held {
			return i.hold(ctx, o, CAAUntilSeen) // holds the order (5.6) and lets the others pass
		}
		if d.CurrentZone == "" {
			return i.hold(ctx, o, OrderCheck) // a host's challenge goes into a live zone (5.3 step 2); with none the order waits
		}
		for _, h := range o.Names {
			if i.lookupCNAME(ctx, h, d) != cnameRight {
				return i.holdForCNAME(ctx, o)
			}
		}
	}
	acct, _ := accountOf(accounts, ca)
	return i.run(ctx, o, acct, st, d)
}

// holdForCNAME holds an order whose challenge names do not point into the zone (5.11 item 2). No CA is asked, so no attempt and no pause is spent; the
// code says on the page and in the alert why it waits. The mark of an earlier attempt that issued is never written over: it is what stops a third
// certificate (run).
func (i *Issuer) holdForCNAME(ctx context.Context, o Order) error {
	next := i.now().Add(CAAUntilSeen)
	u := OrderUpdate{NextTryAt: &next}
	if !(o.ErrorCode == CodeResultInvalid && o.ErrorDetail == detailIssued) {
		code, detail := CodeCNAMEMissing, ""
		u.ErrorCode, u.ErrorDetail = &code, &detail
	}
	return i.cfg.Store.UpdateOrder(ctx, o.ID, u)
}

func (i *Issuer) run(ctx context.Context, o Order, acct Account, st Settings, d Domains) error {
	if i.afterIssue[o.ID] >= 2 {
		// Two certificates are already spent on this order and the write that ends it did not land (a database that was away for
		// longer than the grace). The row's hold is the one of the first mark and is long past, so only this count stops a third
		// certificate of the same names (5.4, 5.8). The end is written again, and the CA is not asked.
		ectx, stop := context.WithTimeout(context.WithoutCancel(ctx), i.storeWait)
		defer stop()
		return i.fail(ectx, o, CodeResultInvalid, detailIssued)
	}
	presenting := OrderPresenting
	start := OrderUpdate{State: &presenting, CA: &acct.CA}
	if !(o.ErrorCode == CodeResultInvalid && o.ErrorDetail == detailIssued) {
		// The mark of an earlier attempt that issued stays: it is what ends this one if it fails after the CA again.
		empty, detail := Code(""), ""
		start.ErrorCode, start.ErrorDetail = &empty, &detail
	}
	if err := i.cfg.Store.UpdateOrder(ctx, o.ID, start); err != nil {
		return err
	}
	acctKey, err := i.openAccountKey(acct)
	if err != nil {
		// An account whose key does not open is lost (5.2). The order goes back to the queue behind the closed gate.
		queued := OrderQueued
		return errors.Join(i.markLost(ctx, acct), i.cfg.Store.UpdateOrder(ctx, o.ID, OrderUpdate{State: &queued}))
	}
	// The key of the certificate lives in this function and nowhere else until it is sealed (5.1).
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	rl := newRelay(i.cfg.Store, o, d.CurrentZone, i.now, i.cfg.Poll)
	rl.onReady = func(ctx context.Context) {
		validating := OrderValidating
		_ = i.cfg.Store.UpdateOrder(ctx, o.ID, OrderUpdate{State: &validating})
	}
	i.lastAsked = i.now()
	sess, err := i.cfg.Connector.Session(ctx, acct.CA, acctKey, acct.KidURL, rl)
	if err != nil {
		return i.orderFailed(ctx, o, acct, err)
	}
	octx, cancel := context.WithTimeout(ctx, orderTimeout)
	defer cancel()
	req := ObtainRequest{
		Names:       o.Names,
		Key:         key,
		Profile:     profileOf(acct.CA),
		ReplacesPEM: i.replacesOf(ctx, o, acct.CA),
	}
	var chain string
	if safego.Run(i.cfg.Log, unitOrder, func() { chain, err = sess.Obtain(octx, req) }) {
		// lego reads the CA's answers in here, the certificate too, so the CA may have issued before the panic. It is treated
		// as a certificate that could not be stored, or the next pass would order the same names again.
		return i.afterIssueFailed(ctx, o, errPanicked)
	}
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err() // a shutdown: the order is queued again at the next start
		}
		return i.orderFailed(ctx, o, acct, err)
	}
	// The CA has issued and the key exists nowhere else. A shutdown or a lost lease that lands here must not stop the store
	// writes: a certificate that is not stored, or at least marked, is asked for again at the next start (5.8). The cancel is
	// cut off for a short grace, so a stalled database still ends the pass.
	sctx, stop := context.WithTimeout(context.WithoutCancel(ctx), i.storeWait)
	defer stop()
	// A panic over the CA's chain is one more way not to store what was issued.
	if safego.Run(i.cfg.Log, unitOrder, func() { err = i.finish(sctx, o, acct, st, d, key, chain) }) {
		err = errPanicked
	}
	if err != nil {
		var ps *postStoreError
		if errors.As(err, &ps) {
			// FinishOrder committed: the certificate is stored and the order is done. Nothing more is marked on it.
			delete(i.afterIssue, o.ID)
			i.reportAfterCancel(ctx, o, ps.err, true)
			return ps.err
		}
		// The mark gets its own grace: finish may have used up sctx (a lock wait), and a mark written on a dead context
		// would leave no hold, so the next pass would ask the CA again.
		err = i.afterIssueFailed(ctx, o, err)
		i.reportAfterCancel(ctx, o, err, false)
		return err
	}
	delete(i.afterIssue, o.ID)
	return nil
}

// StoreGrace is how long each store write step after the CA issued may run when the pass is cancelled. An Issuer holds
// its own copy (storeWait), so a test can shorten it without a package-level variable. The adapter's lease counts two of them.
const StoreGrace = 30 * time.Second

// reportAfterCancel logs the error of the store writes after the CA issued when the pass was cancelled. hold reports a Tick
// error only while its context lives, and these writes are the ones the operator most needs to hear about. A log line is a
// constant message and the class of the error (closed-values-in-logs): the text of a store error can name a host or a row.
// stored says which write failed, so the line never claims a store write failed for a certificate that is stored.
func (i *Issuer) reportAfterCancel(ctx context.Context, o Order, err error, stored bool) {
	if err == nil || ctx.Err() == nil || i.cfg.Log == nil {
		return
	}
	class := logattr.ErrOther
	if errors.Is(err, context.DeadlineExceeded) {
		class = logattr.ErrTimeout
	}
	if stored {
		i.cfg.Log.Error("acme: the certificate is stored; closing the waiting_node alert failed after a cancel", logattr.ID("order", o.ID), logattr.Enum("error_class", class))
		return
	}
	i.cfg.Log.Error("acme: a certificate was issued and the store write failed after a cancel", logattr.ID("order", o.ID), logattr.Enum("error_class", class))
}

// postStoreError is an error of finish after FinishOrder committed. It is not a failure after issuance: the certificate is
// stored, so run reports it without marking or failing the done order. The alert it concerns is closed by the planner's own pass.
type postStoreError struct{ err error }

func (e *postStoreError) Error() string { return e.err.Error() }
func (e *postStoreError) Unwrap() error { return e.err }

// detailIssued marks an order whose CA call issued a certificate that could not be stored. It is written in error_detail
// beside acme_result_invalid, and survives a restart (ResetStuck leaves both columns), so a crash loop cannot keep asking.
const detailIssued = "issued_unstored"

// afterIssueFailed handles a store error after the CA has issued and the key is gone: asking again issues a second
// certificate for the same names. One such retry is allowed, for a store error that passes (a deadlock, a restart of the
// database), after a hold of OrderRetry; the same order failing twice has a cause that waiting does not remove, so it ends as
// failed with acme_result_invalid. The planner then makes no new order for the set for AfterIssuePause (plan.go), because
// every order costs up to two public certificates and the CA's duplicate-certificate limit would lock the real renewal out.
// The first failure is marked in the row; the count in memory covers a store that cannot write the mark.
func (i *Issuer) afterIssueFailed(ctx context.Context, o Order, cause error) error {
	ctx, stop := context.WithTimeout(context.WithoutCancel(ctx), i.storeWait)
	defer stop()
	i.afterIssue[o.ID]++
	if i.afterIssue[o.ID] < 2 && !(o.ErrorCode == CodeResultInvalid && o.ErrorDetail == detailIssued) {
		code, detail, next := CodeResultInvalid, detailIssued, i.now().Add(OrderRetry)
		return errors.Join(cause, i.cfg.Store.UpdateOrder(ctx, o.ID, OrderUpdate{ErrorCode: &code, ErrorDetail: &detail, NextTryAt: &next}))
	}
	// The count is dropped only when the end is written: a failed write keeps it, so the third attempt in this process is
	// still refused, and run refuses it before it asks the CA.
	// failWith drops the entry once the end is written, or found already written.
	if ferr := i.fail(ctx, o, CodeResultInvalid, detailIssued); ferr != nil {
		return errors.Join(cause, ferr)
	}
	return cause
}

// intakeKey is the public key an order's key is sealed to.
func (i *Issuer) intakeKey(k certcheck.Kind) intakeseal.PublicKey {
	if k == certcheck.Wildcard {
		return i.cfg.WildcardIntake
	}
	return i.cfg.WebIntake
}

// replacesOf is the chain of the active issued row of the same CA and names that this order renews, for ARI's `replaces`
// (5.3 step 1). Empty for none, and always for a test.
func (i *Issuer) replacesOf(ctx context.Context, o Order, ca CA) string {
	if o.Purpose != PurposeRenew {
		return ""
	}
	rows, err := i.cfg.Store.CertRows(ctx)
	if err != nil {
		return ""
	}
	var best CertRow
	var bestEnd time.Time
	for _, r := range rows {
		if r.State != "active" || r.Source != SourceIssued || r.Kind != o.Kind || r.ACMECA != ca {
			continue
		}
		ch, err := certcheck.ParseChain([]byte(r.ChainPEM))
		if err != nil || !sameNames(leafNames(ch[0]), o.Names) {
			continue
		}
		if ch[0].NotAfter.After(bestEnd) {
			best, bestEnd = r, ch[0].NotAfter
		}
	}
	return best.ChainPEM
}

// orderFailed ends an order for the CA's answer (5.3 errors). The waiting_node outcome is the one that is not a failure.
func (i *Issuer) orderFailed(ctx context.Context, o Order, acct Account, err error) error {
	var nn *NodesNotReadyError
	if errors.As(err, &nn) {
		code := CodeNodesNotReady
		if o.Purpose == PurposeTest {
			return i.failWith(ctx, o, code, "", nn.Missing)
		}
		st, next := OrderWaitingNode, i.now().Add(WaitingRetry)
		if err := i.cfg.Store.UpdateOrder(ctx, o.ID, OrderUpdate{State: &st, ErrorCode: &code, MissingNodes: &nn.Missing, NextTryAt: &next}); err != nil {
			return err
		}
		d, derr := i.cfg.Store.Domains(ctx)
		if derr != nil {
			return derr
		}
		return i.cfg.Store.Raise(ctx, "warning", AlertWaitingNode, alertKey(o.Kind, zoneOf(o), d), map[string]string{"key": alertKey(o.Kind, zoneOf(o), d), "code": string(code)})
	}
	if errors.Is(err, errUnwantedName) {
		return i.fail(ctx, o, CodeNamesUnwanted, "")
	}
	var ce *CAError
	if errors.As(err, &ce) {
		switch ce.Kind {
		case FailTermsNeeded:
			// The terms moved: read them again and wait for a new acceptance (5.3).
			if info, derr := i.cfg.Connector.Directory(ctx, acct.CA); derr == nil && info.TermsURL != "" {
				next := acct
				next.TermsURL, next.AcceptedTermsURL, next.State = info.TermsURL, "", AccountTerms
				if serr := i.saveAccount(ctx, acct, next); serr != nil {
					return serr
				}
			}
		case FailAccountMismatch:
			if lerr := i.markLost(ctx, acct); lerr != nil {
				return lerr
			}
		}
	}
	return i.fail(ctx, o, codeOf(err), detailOf(err))
}

func (i *Issuer) fail(ctx context.Context, o Order, code Code, detail string) error {
	return i.failWith(ctx, o, code, detail, nil)
}

func (i *Issuer) failWith(ctx context.Context, o Order, code Code, detail string, missing []uuid.UUID) error {
	st, fin := OrderFailed, i.now()
	u := OrderUpdate{State: &st, ErrorCode: &code, ErrorDetail: &detail, Finished: &fin}
	if missing != nil {
		u.MissingNodes = &missing
	}
	err := i.cfg.Store.UpdateOrder(ctx, o.ID, u)
	if err == nil || errors.Is(err, ErrOrderEnded) {
		// The order has ended, by this write or before it, so no later pass counts it again; the entry would otherwise leak.
		delete(i.afterIssue, o.ID)
	}
	return err
}

// finish is 5.3 step 8: the result passes certcheck and its names equal the order's, then the key is sealed and the row is
// inserted with the order's end in one transaction. A test order stops before the insert and throws its key away.
func (i *Issuer) finish(ctx context.Context, o Order, acct Account, st Settings, d Domains, key *ecdsa.PrivateKey, chain string) error {
	now := i.now()
	test := o.Purpose == PurposeTest
	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	if err != nil {
		return err
	}
	opts := certcheck.Options{KeyPublic: pubDER, Roots: i.cfg.Roots}
	if test {
		// Staging's root is not a public one. A test checks the shape, the names and the key against the chain's own top,
		// which is everything "skips the root check" leaves of Check (5.3 step 8).
		certs, perr := certcheck.ParseChain([]byte(chain))
		if perr != nil {
			return i.fail(ctx, o, CodeResultInvalid, "")
		}
		pool := x509.NewCertPool()
		pool.AddCert(certs[len(certs)-1])
		opts.Roots = pool
	}
	res, err := certcheck.Check([]byte(chain), o.Kind, scopeOf(o, d), now, opts)
	if err != nil || !sameNames(res.Names, o.Names) {
		return i.fail(ctx, o, CodeResultInvalid, "")
	}
	if test {
		fin, stDone := now, OrderDone
		return i.cfg.Store.UpdateOrder(ctx, o.ID, OrderUpdate{State: &stDone, Finished: &fin})
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	clear(der)
	pub, purpose := i.cfg.WildcardIntake, intakeseal.Wildcard
	if o.Kind != certcheck.Wildcard {
		pub, purpose = i.cfg.WebIntake, intakeseal.Web
	}
	sealed, err := intakeseal.Seal(pub, purpose, keyPEM)
	clear(keyPEM)
	if err != nil {
		return err
	}
	_, err = i.cfg.Store.FinishOrder(ctx, o.ID, NewCert{
		Kind: o.Kind, ChainPEM: res.ChainPEM, SealedKey: sealed, Names: res.Names,
		NotBefore: res.NotBefore, NotAfter: res.NotAfter, CA: acct.CA,
	})
	if errors.Is(err, ErrSlotsFull) {
		return i.fail(ctx, o, CodeSlotsFull, "")
	}
	if err != nil {
		return err
	}
	// The new row may be the successor a pending revocation waits for (5.5): look at them again at the next pass.
	i.lastRevoke = time.Time{}
	k := alertKey(o.Kind, zoneOf(o), d)
	if err := i.cfg.Store.Close(ctx, AlertWaitingNode, k); err != nil {
		return &postStoreError{err}
	}
	return nil
}

// scopeOf is what Check judges an order's result against: the one zone, or the one host.
func scopeOf(o Order, d Domains) certcheck.Scope {
	if o.Kind == certcheck.Wildcard {
		return certcheck.Scope{Zones: []string{zoneOf(o)}}
	}
	return certcheck.Scope{Host: d.Host(o.Kind)}
}

// zoneOf is the zone of a wildcard order: its first name, the bare zone (ZoneNames puts it first).
func zoneOf(o Order) string {
	if o.Kind != certcheck.Wildcard || len(o.Names) == 0 {
		return ""
	}
	return strings.ToLower(o.Names[0])
}

// namesWanted is the rule of 5.1: an order's names are the three of a live zone (not the placeholder), or those of the automatic panel or admin
// certificate whose switch is on (certcheck.HostNames). Anything else, such as a zone that has ended or a host whose switch
// is off, is names_unwanted.
func (i *Issuer) namesWanted(o Order, d Domains, st Settings) bool {
	switch o.Kind {
	case certcheck.Wildcard:
		for _, z := range d.LiveZones {
			if sameNames(o.Names, certcheck.ZoneNames(z)) {
				return true
			}
		}
		return false
	case certcheck.Panel:
		return st.AutoPanel && d.PanelHost != "" && sameNames(o.Names, certcheck.HostNames(o.Kind, d.PanelHost))
	case certcheck.Admin:
		return st.AutoAdmin && d.AdminHost != "" && sameNames(o.Names, certcheck.HostNames(o.Kind, d.AdminHost))
	}
	return false
}

// sameNames compares two name sets without case or order.
func sameNames(a, b []string) bool {
	norm := func(in []string) []string {
		out := make([]string, len(in))
		for i, n := range in {
			out[i] = strings.ToLower(n)
		}
		sort.Strings(out)
		return slices.Compact(out)
	}
	return slices.Equal(norm(a), norm(b))
}

func leafNames(c *x509.Certificate) []string { return c.DNSNames }

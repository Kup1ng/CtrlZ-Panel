package updates

import (
	"context"
	"errors"
	"path/filepath"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// This file is p6-ops 4.2 item 5: the daily judgement of how long the installed root and each of its grants still have. The worker says it,
// and not only the Trust page, because renewing is an offline ceremony with two of the three root keys: the owner needs the notice while
// there is time to do it, and a page nobody opens gives none. Without it the first sign is an update that has already stopped.

// The two alert kinds of the judge (6.6). Both are on the list of worker_alert_close since migration 0117.
const (
	AlertTrustExpiring = "trust_expiring"
	AlertTrustCritical = "trust_critical"
)

const (
	// trustWarnLeft and trustCriticalLeft are the two notices of 4.2 item 5. An end that has passed is within the second one.
	trustWarnLeft     = 90 * day
	trustCriticalLeft = 30 * day
	// trustEvery is the "daily" of 4.2 item 5. It is also how soon an alert an admin acknowledged opens again while the end is still near:
	// more often and the acknowledgement would be worth nothing.
	trustEvery = day
	// trustRetry is the wait after a judgement that could not finish (no readable root.json, a store that refused).
	trustRetry = time.Hour
)

// trustSubject is what a trust alert is about, and its key: the root, or one of its grants. The words are those the admin page names them
// by (ops.trust.roles), so the set is closed.
type trustSubject string

const (
	trustRoot    trustSubject = "root"
	trustBundle  trustSubject = "bundle"
	trustPolicy  trustSubject = "policy"
	trustCatalog trustSubject = "catalog"
)

// Valid reports membership of the closed set.
func (s trustSubject) Valid() bool {
	switch s {
	case trustRoot, trustBundle, trustPolicy, trustCatalog:
		return true
	}
	return false
}

// String is the alert key.
func (s trustSubject) String() string { return string(s) }

// trustParams are the params of a trust alert: the version of the root that was judged and when the subject ends. The key is added by
// AlertOnce. No code: an open alert is not raised again when the end passes, so a word for "ended" would be wrong for part of its life.
type trustParams struct {
	Version   uint64 `json:"version"`
	ExpiresAt int64  `json:"expires_at"`
}

// trustEnd is when one subject ends. held is false for a grant the root does not have (the first root of P4 had no catalog grant): there
// is nothing that ends, so nothing is said.
type trustEnd struct {
	subject trustSubject
	ends    int64
	held    bool
}

// trustEnds reads the four subjects from a root. The first grant of a role counts, as the verifier takes it. The policy grant is judged
// too although no verifier refuses it when it ends (SC 13): the alert is how that end is noticed at all.
func trustEnds(r *signv1.Root) []trustEnd {
	grant := func(s trustSubject, role signv1.Role) trustEnd {
		for _, g := range r.GetRoles() {
			if g.GetRole() == role {
				return trustEnd{subject: s, ends: g.GetExpiresAt(), held: true}
			}
		}
		return trustEnd{subject: s}
	}
	return []trustEnd{
		{subject: trustRoot, ends: r.GetExpiresAt(), held: true},
		grant(trustBundle, signv1.Role_ROLE_BUNDLE),
		grant(trustPolicy, signv1.Role_ROLE_POLICY),
		grant(trustCatalog, signv1.Role_ROLE_CATALOG),
	}
}

// wantTrustAlert is the alert a subject should have open now, or "" for none. An end of 0, which a verifier counts as ended ("never
// expires" is not a value an offline root may have), falls in the past and so is critical without a case of its own.
func wantTrustAlert(end trustEnd, now time.Time) string {
	if !end.held {
		return ""
	}
	switch left := time.Unix(end.ends, 0).Sub(now); {
	case left <= trustCriticalLeft:
		return AlertTrustCritical
	case left <= trustWarnLeft:
		return AlertTrustExpiring
	}
	return ""
}

// trustDue says a judgement is due. next further away than a day can only mean the clock was set back since it was written; waiting for
// it could then be waiting for years.
func trustDue(next, now time.Time) bool {
	return next.IsZero() || !now.Before(next) || next.Sub(now) > trustEvery
}

var errRootUnreadable = errors.New("updates: the root of trust cannot be read")

// judgeTrust brings the trust alerts in step with the installed root.json: at the first pass of a worker that holds lease `updates` and
// then daily. It needs neither the bundles tree nor a source. `root install` starts the worker anew, but the engine does not release the
// lease when it stops and the new process has another holder name, so a rotation closes the alerts within the lease time (5 minutes) of
// the restart, not at the restart itself.
func (e *Engine) judgeTrust(ctx context.Context) error {
	now := e.now()
	if !trustDue(e.nextTrust, now) {
		return nil
	}
	e.nextTrust = now.Add(trustRetry)
	root, err := trust.ReadRootFile(filepath.Join(e.cfg.TrustDir, "root.json"))
	if err != nil {
		// A host whose root cannot be read cannot be judged, and no alert is closed on a guess.
		return errRootUnreadable
	}
	var errs []error
	for _, end := range trustEnds(root) {
		if err := e.syncTrustAlert(ctx, root.GetVersion(), end, now); err != nil {
			errs = append(errs, err)
		}
	}
	if len(errs) == 0 {
		e.nextTrust = now.Add(trustEvery)
	}
	return errors.Join(errs...)
}

// syncTrustAlert leaves one subject with the one alert it should have. The raise comes before the close, so a worker that stops between
// the two leaves both open and never neither; each is a transaction of its own, as every alert is (raise, closeAlert).
func (e *Engine) syncTrustAlert(ctx context.Context, version uint64, end trustEnd, now time.Time) error {
	key := closed.NewKey(end.subject)
	want := wantTrustAlert(end, now)
	if want != "" {
		params, err := closed.NewParams(trustParams{Version: version, ExpiresAt: end.ends})
		if err != nil {
			return err
		}
		severity := sevWarning
		if want == AlertTrustCritical {
			severity = sevCritical
		}
		if err := e.db.Do(ctx, func(tx Tx) error {
			_, err := tx.AlertOnce(severity, want, key, params)
			return err
		}); err != nil {
			return err
		}
	}
	for _, kind := range []string{AlertTrustExpiring, AlertTrustCritical} {
		if kind == want {
			continue
		}
		if err := e.db.Do(ctx, func(tx Tx) error {
			_, err := tx.WorkerAlertClose(kind, key)
			return err
		}); err != nil {
			return err
		}
	}
	return nil
}

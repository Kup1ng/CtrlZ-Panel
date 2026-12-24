package updates

import (
	"context"
	"strconv"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The alert kinds of an update class (p6-ops 6.6). The two of the root of trust are trustjudge.go's. The other worker kinds of that table belong
// to the issuer and the host firewall; migration 0117's worker_alert_close takes all fourteen.
const (
	AlertFailed    = "update_failed"
	AlertStale     = "update_stale"
	AlertAvailable = "update_available"
)

// Severities of the alerts of this package.
const (
	sevWarning  = "warning"
	sevCritical = "critical"
	sevInfo     = "info"
)

// alertParams are the params of an alert (p6-ops 6.6: "an alert names key, version and code"). The key is added by AlertOnce. Every field
// is a closed kind, so no content of a source reaches the admin page through an alert; the words of a held reason or an available release
// live in the class row, which has its own length limits.
type alertParams struct {
	Class   Class `json:"class"`
	Version int64 `json:"version"`
}

// codeParams add the code the class last failed with, for the alerts that follow a failure. A separate type, because a closed field has no
// "empty" value: an alert about a version with no failure behind it simply has no code.
type codeParams struct {
	Class   Class `json:"class"`
	Version int64 `json:"version"`
	Code    Code  `json:"code"`
}

// failureStreak is how many failures in a row raise update_failed (6.6: three, or 24 hours of them).
const failureStreak = 3

// failureWindow is the other way into update_failed: failures that have lasted this long, whatever their count.
const failureWindow = 24 * time.Hour

// wantFailed says the class has failed three times in a row, or has been failing for 24 hours (since is the start of the streak, zero when
// unknown).
func wantFailed(st store.UpdateClass, since, now time.Time) bool {
	if !st.Enabled || st.Failures == 0 {
		return false
	}
	return st.Failures >= failureStreak || (!since.IsZero() && now.Sub(since) >= failureWindow)
}

// wantStale says the class is past the matrix's age.
func wantStale(st store.UpdateClass) bool { return st.State == stateStale }

// alertSet is what one class should have open now.
type alertSet struct {
	failed, stale, available bool
}

// The writers of available_version keep it empty unless the release it names is newer than what the panel holds (mirror.go), so a
// non-empty value is the whole condition of update_available.
func desiredAlerts(st store.UpdateClass, since, now time.Time) alertSet {
	return alertSet{
		failed:    wantFailed(st, since, now),
		stale:     st.Enabled && wantStale(st),
		available: st.Enabled && st.AvailableVersion != "",
	}
}

// raise raises an alert once and close ends it: each its own transaction, because an alert ranks below the band of the other tables
// (3.2) and must never be held by a transaction that is about to fail.
func (e *Engine) raise(ctx context.Context, severity, kind string, class Class, version int64, code Code) error {
	var (
		params closed.Params
		err    error
	)
	if code.Valid() {
		params, err = closed.NewParams(codeParams{Class: class, Version: version, Code: code})
	} else {
		// No code, or one the row holds that is not on the list of 6.6: the alert still names the class and the version.
		params, err = closed.NewParams(alertParams{Class: class, Version: version})
	}
	if err != nil {
		return err
	}
	key := closed.NewKey(class)
	return e.db.Do(ctx, func(tx Tx) error {
		_, err := tx.AlertOnce(severity, kind, key, params)
		return err
	})
}

func (e *Engine) closeAlert(ctx context.Context, kind string, class Class) error {
	key := closed.NewKey(class)
	return e.db.Do(ctx, func(tx Tx) error {
		_, err := tx.WorkerAlertClose(kind, key)
		return err
	})
}

// syncAlerts brings the three kinds of every class in step with its row: raise what is true, close what is not. AlertOnce is a no-op while
// an alert is open, so calling it each minute costs a statement and never a second row; WorkerAlertClose is a no-op when none is open.
func (e *Engine) syncAlerts(ctx context.Context, rows []store.UpdateClass, now time.Time) {
	for _, st := range rows {
		spec, ok := specOf(Class(st.Class))
		if !ok || spec.Class == ClassCertificate {
			continue
		}
		class := spec.Class
		want := desiredAlerts(st, e.firstFail[class], now)
		code := Code(st.LastError)
		var version int64
		if st.ActiveVersion != nil {
			version = *st.ActiveVersion
		}
		type step struct {
			kind, sev string
			on        bool
		}
		for _, s := range []step{
			{AlertFailed, sevWarning, want.failed},
			{AlertStale, sevCritical, want.stale},
			{AlertAvailable, sevInfo, want.available},
		} {
			var err error
			switch {
			case s.on && s.kind == AlertAvailable:
				err = e.raise(ctx, s.sev, s.kind, class, availableNumber(st.AvailableVersion), "")
			case s.on:
				err = e.raise(ctx, s.sev, s.kind, class, version, code)
			default:
				err = e.closeAlert(ctx, s.kind, class)
			}
			if err != nil && ctx.Err() == nil {
				e.logErr(stageAlerts, err)
			}
		}
	}
}

// availableNumber is the numeric version of an available release (a mirror hint), and 0 for a tag such as an Xray release name, which the
// row carries in words.
func availableNumber(v string) int64 {
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

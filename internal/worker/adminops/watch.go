// Package adminops is the worker's watch over the backups and the upgrade (p7-admin-ops 9.5). A dead timer raises nothing, so the alerts
// of the host's backups come from here: the watch reads only ops_status and ops_runs, which the host tool writes through the admin
// container, judges them with opsrec.Conditions (the one definition the page of 9.11 shares), raises each condition with AlertOnce under
// the key `panel`, and ends its own alerts with worker_alert_close when the condition is gone.
package adminops

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Every is the beat of the watch (the table of 9.5 and the loops list: every 5 minutes). It is also what bounds how late a dead timer is
// seen: the status row is stale after 15 minutes, and the watch looks at it three times in that time.
const Every = 5 * time.Minute

// Tx is what the watch needs of one global transaction; store.GlobalTx has exactly these methods, and every statement is the store's, so
// the worker's grants (SELECT on the two tables, INSERT on alerts, the one close function) are the whole boundary.
type Tx interface {
	OpsStatusGet() (at, now time.Time, detail []byte, found bool, err error)
	OpsLastGood() ([]store.OpsGood, error)
	OpsUpgradeFailed() (bool, error)
	AlertOnce(severity, kind string, key closed.Key, params closed.Params) (bool, error)
	WorkerAlertClose(kind string, key closed.Key) (int, error)
}

// DB runs a function in one global transaction.
type DB interface {
	Do(ctx context.Context, fn func(Tx) error) error
}

// PG is the DB over the worker's store.
type PG struct{ S *store.Store }

var _ DB = PG{}

// Do implements DB.
func (p PG) Do(ctx context.Context, fn func(Tx) error) error {
	return p.S.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error { return fn(g) })
}

// scope is the key of every alert of the watch: the panel host. One open alert of a kind at a time (alerts_open_key_uq).
type scope string

const scopePanel scope = "panel"

func (s scope) String() string { return string(s) }
func (s scope) Valid() bool    { return s == scopePanel }

// alertParams are the params of an alert: the kind again, because the admin's page shows what the alert says and a closed kind is all it
// needs. No path, no name and no value of the status row reaches an alert (9.5).
type alertParams struct {
	Reason opsrec.AlertKind `json:"reason"`
}

// Watch is the loop.
type Watch struct {
	db  DB
	log *slog.Logger
	now appclock.Func
	// raisedChange is the change time of the recipient file the watch last raised backup_recipients_changed for. The alert is an event that
	// only an ack ends (9.5), and the watch cannot read the alerts table to see whether it was acked, so it raises once per change; a worker
	// that restarts inside the 24 hours raises it once more, which is a repeated warning and never a lost one.
	raisedChange string
}

// Config builds a Watch.
type Config struct {
	DB  DB
	Log *slog.Logger
	Now appclock.Func
}

// New builds the watch.
func New(c Config) (*Watch, error) {
	if c.DB == nil || c.Log == nil {
		return nil, errors.New("adminops: the watch needs a database and a log")
	}
	now := c.Now
	if now == nil {
		now = appclock.Now
	}
	return &Watch{db: c.DB, log: c.Log, now: now}, nil
}

// Run looks at the rows now and then every Every, until ctx ends.
func (w *Watch) Run(ctx context.Context) error {
	t := time.NewTicker(Every)
	defer t.Stop()
	for {
		if err := w.Step(ctx); err != nil && ctx.Err() == nil {
			// The error text of a store call carries no driver detail (store.sanitize); the kind of failure is all the log needs.
			w.log.Warn("backup watch could not read its rows")
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// facts reads the rows in one transaction and builds what Conditions judges. The status row and the runs are read together so a run that
// finishes between the two reads cannot make a late backup look on time.
func (w *Watch) facts(ctx context.Context) (opsrec.Facts, error) {
	var f opsrec.Facts
	err := w.db.Do(ctx, func(tx Tx) error {
		at, dbNow, detail, found, err := tx.OpsStatusGet()
		if err != nil {
			return err
		}
		good, err := tx.OpsLastGood()
		if err != nil {
			return err
		}
		failed, err := tx.OpsUpgradeFailed()
		if err != nil {
			return err
		}
		f.Now, f.UpgradeFailed, f.LastGood = dbNow.UTC(), failed, map[opsrec.Kind]time.Time{}
		for _, g := range good {
			if k, ok := opsrec.ParseKind(g.Kind); ok {
				f.LastGood[k] = g.FinishedAt.UTC()
			}
		}
		if !found {
			return nil
		}
		f.StatusAt = at.UTC()
		var st opsrec.Status
		// A row that does not read is a row nobody can judge, and the row is only ever written by the closed decoder: treat it as absent
		// and let its age speak (backup_status_stale fires 15 minutes after the last good one).
		if json.Unmarshal(detail, &st) == nil {
			f.Status = &st
		}
		return nil
	})
	return f, err
}

// Step is one look: raise what holds, close what does not.
func (w *Watch) Step(ctx context.Context) error {
	f, err := w.facts(ctx)
	if err != nil {
		return err
	}
	return w.apply(ctx, opsrec.Conditions(f), f)
}

func (w *Watch) apply(ctx context.Context, holds []opsrec.AlertKind, f opsrec.Facts) error {
	on := map[opsrec.AlertKind]bool{}
	for _, k := range holds {
		on[k] = true
	}
	key := closed.NewKey(scopePanel)
	// A status row that stopped being written holds only backup_status_stale (every other field of it is old news), and that is no reason to
	// end the alerts it raised while it was fresh: a gap or a broken chain does not mend because the host went quiet. They end when the host
	// is back and says so.
	// A row that does not decode is in the same case (opsrec.Conditions): nothing in it can say that an alert is over.
	stale := !f.StatusAt.IsZero() && (f.Status == nil || f.Now.Sub(f.StatusAt) > opsrec.StaleAfter)
	var errs []error
	for _, k := range opsrec.AllAlerts() {
		switch {
		case k == opsrec.AlertRecipientsChanged:
			// Only an ack ends it: the watch never closes it.
			if on[k] && f.Status != nil && f.Status.RecipientsChangedAt != w.raisedChange {
				if err := w.raise(ctx, k, key); err == nil {
					w.raisedChange = f.Status.RecipientsChangedAt
				} else {
					errs = append(errs, err)
				}
			}
		case on[k]:
			errs = append(errs, w.raise(ctx, k, key))
		case stale:
		default:
			errs = append(errs, w.close(ctx, k, key))
		}
	}
	return errors.Join(errs...)
}

func (w *Watch) raise(ctx context.Context, k opsrec.AlertKind, key closed.Key) error {
	params, err := closed.NewParams(alertParams{Reason: k})
	if err != nil {
		return err
	}
	// One transaction for each alert: an alert ranks below the band of the other tables (3.2), and a failure of one must not undo another.
	return w.db.Do(ctx, func(tx Tx) error {
		raised, err := tx.AlertOnce(k.Severity(), string(k), key, params)
		if raised {
			w.log.Warn("backup alert raised", logattr.Enum("kind", k))
		}
		return err
	})
}

func (w *Watch) close(ctx context.Context, k opsrec.AlertKind, key closed.Key) error {
	return w.db.Do(ctx, func(tx Tx) error {
		n, err := tx.WorkerAlertClose(string(k), key)
		if n > 0 {
			w.log.Info("backup alert closed", logattr.Enum("kind", k))
		}
		return err
	})
}

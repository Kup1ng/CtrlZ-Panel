package updates

import (
	"context"
	"errors"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// The scheduler (p6-ops 6.1): each class that has an online source is tried on its interval, with the backoff of 6.6 after a failure. The
// work of a class is its fetch function writing a directory and its importer reading it (data kinds), or the release mirror (binary kinds).

var errOffline = errors.New("updates: the class has no online source")

// The two answers of a fetch function that fetched nothing (p6-ops 6.7). A run that asked no source is no success: recorded as one it
// would move last_ok_at every day and update_stale could never fire. So it is an answer of its own, the importer is not run, and only
// the clock of the class moves.
var (
	// ErrNoSource says no source of the class is on.
	ErrNoSource = errors.New("updates: no source of the class is on")
	// ErrNothingDue says a source is on and each is younger than its period.
	ErrNothingDue = errors.New("updates: no source of the class is due")
)

// classes tries every class that is due, one after the other, renewing the lease before each.
func (e *Engine) classes(ctx context.Context) error {
	rows, err := e.classRows(ctx)
	if err != nil {
		return err
	}
	now := e.now()
	for _, st := range rows {
		spec, ok := specOf(Class(st.Class))
		if !ok || spec.Class == ClassCertificate || !due(st, now) {
			continue
		}
		if err := e.renew(ctx); err != nil {
			return err
		}
		if _, err := e.runClass(ctx, spec); err != nil && !errors.Is(err, errOffline) {
			return err
		}
	}
	return nil
}

// getterFor is the fetch client of the class's family (6.5); nil when that source is off.
func (e *Engine) getterFor(c Class) fetch.Getter {
	switch c {
	case ClassFilters, ClassServices, ClassGeoIP:
		return e.cfg.Catalog
	case ClassDNSRoot:
		return e.cfg.Root
	case ClassXray, ClassUnbound, ClassNode, ClassPanel, ClassOS:
		return e.cfg.Release
	}
	return nil
}

// runClass makes one try of a class and records it. The returned word is how the try ended, empty for a success (a code of 6.6, or
// nothing_due); the error is a failure of the machinery (a lost lease, a store that is down), which is not recorded against the class.
func (e *Engine) runClass(ctx context.Context, spec Spec) (string, error) {
	var (
		o   outcome
		err error
	)
	if !e.hasSource(spec) {
		// A fetch the operator asked for on a class with no source here is not a try: nothing was fetched, so nothing is recorded (a
		// success would reset the age of a class that is stale, and the failures of one that fails).
		return "", errOffline
	}
	// The lease is kept for the length of the try: a fetch may take ten minutes (6.5), twice the lease.
	outer := ctx
	ctx, stop := e.holdLease(outer)
	defer stop()
	if f, has := e.fetchers[spec.Class]; has {
		o, err = e.runFetch(ctx, spec, f)
	} else {
		o, err = e.runRelease(ctx, spec)
	}
	if ctx.Err() != nil && outer.Err() == nil {
		// The beat ended the step because the lease was lost. What the step answered (a cancelled fetch is an import_failed here) is not the
		// source's word, so nothing is recorded and an operator's request stays open for the next holder of the lease (O3b-r2-1).
		return "", errLeaseLost
	}
	if err != nil {
		return "", err
	}
	// A try an operator asked for moves the clock too: the next one is an interval (or a backoff) from now, so the same pass does not
	// fetch a second time.
	o.scheduled = true
	if err := e.record(ctx, spec.Class, o); err != nil {
		return "", err
	}
	return o.answer(), nil
}

// fetchCode maps the error of a fetch function to a code of 6.6: a *fetch.Error keeps its own, anything else is a failed import.
func fetchCode(err error) Code {
	if c, ok := fetch.CodeOf(err); ok {
		if code := Code(c); code.Valid() {
			return code
		}
	}
	return CodeImportFailed
}

// runFetch is the online path of a data class: the class's fetch function writes a staging directory, the importer reads it with a nil
// manifest (6.4). There is no bundle row for it; the importer's own tables are the record, and a geoip or dnsroot publish makes its row.
func (e *Engine) runFetch(ctx context.Context, spec Spec, f FetchFunc) (outcome, error) {
	imp, ok := e.importer[spec.Kind]
	if !ok {
		return outcome{}, errOffline
	}
	if !e.checkSpace(0) {
		return outcome{code: CodeNoSpace}, nil
	}
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return outcome{}, err
	}
	defer br.Close()
	stg, err := newStaging(br, "fetch-")
	if err != nil {
		return outcome{}, err
	}
	defer removeAll(br, stg)
	abs := filepath.Join(e.cfg.BundlesDir, filepath.FromSlash(stg))
	if err := f(ctx, e.getterFor(spec.Class), abs); err != nil {
		if ctx.Err() != nil {
			return outcome{}, ctx.Err()
		}
		switch {
		case errors.Is(err, ErrNoSource):
			return outcome{empty: emptyNoSource}, nil
		case errors.Is(err, ErrNothingDue):
			return outcome{empty: emptyNothingDue}, nil
		}
		return outcome{code: fetchCode(err)}, nil
	}
	sub, err := br.OpenRoot(stg)
	if err != nil {
		return outcome{}, err
	}
	defer sub.Close()
	r, err := imp.Import(ctx, sub.FS(), nil, OriginOnline)
	if err != nil {
		return outcome{}, err
	}
	o := resultOutcome(0, r)
	if o.code != "" {
		e.log.Warn("import failed", logattr.Enum("code", o.code))
	}
	return o, nil
}

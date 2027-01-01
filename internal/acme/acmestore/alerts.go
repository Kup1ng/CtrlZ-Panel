package acmestore

import (
	"context"
	"errors"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/acme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// An alert holds closed values alone (closed-values-in-logs): the kind, the key and the severity are members of a list, and
// the params are an id and a code. The issuer's seam carries text, so this file is where text that is on no list is refused.

// alertKey is a key of p6-ops 6.6: a name set, or a CA for the alerts of an account.
type alertKey string

// String is the stored text.
func (k alertKey) String() string { return string(k) }

// Valid reports membership of the closed set.
func (k alertKey) Valid() bool {
	switch k {
	case "wildcard", "wildcard_prev", "panel", "claim", "admin", "letsencrypt", "letsencrypt_staging", "zerossl":
		return true
	}
	return false
}

// alertKind says the kind is one the issuer raises.
func alertKind(kind string) bool {
	switch kind {
	case acme.AlertRenewFailed, acme.AlertExpiring, acme.AlertCritical, acme.AlertRevokePending, acme.AlertApplyLate, acme.AlertCAAMissing,
		acme.AlertWaitingNode, acme.AlertTermsChanged:
		return true
	}
	return false
}

// A closed field has no empty value, so each combination of the two params is its own type.
type versionParams struct {
	Version uuid.UUID `json:"version"`
}

type codeParams struct {
	Code acme.Code `json:"code"`
}

type versionCodeParams struct {
	Version uuid.UUID `json:"version"`
	Code    acme.Code `json:"code"`
}

// paramsOf checks the params of the seam and encodes them. `version` is the id of a certificate row; `key` is written by
// AlertOnce itself.
func paramsOf(m map[string]string) (closed.Params, error) {
	var (
		version uuid.UUID
		code    acme.Code
		err     error
	)
	for name, v := range m {
		switch name {
		case "key":
		case "version":
			if version, err = uuid.Parse(v); err != nil {
				return closed.Params{}, errors.New("acmestore: an alert's version is no certificate id")
			}
		case "code":
			c, ok := acme.ParseCode(v)
			if !ok {
				return closed.Params{}, errors.New("acmestore: an alert's code is on no list")
			}
			code = c
		default:
			return closed.Params{}, errors.New("acmestore: an alert has a param that is not of 6.6")
		}
	}
	switch {
	case version != uuid.Nil && code != "":
		return closed.NewParams(versionCodeParams{Version: version, Code: code})
	case version != uuid.Nil:
		return closed.NewParams(versionParams{Version: version})
	case code != "":
		return closed.NewParams(codeParams{Code: code})
	}
	return closed.Params{}, nil
}

// Raise implements acme.Store. AlertOnce writes nothing while the alert of the kind and key is open.
func (p *PG) Raise(ctx context.Context, severity, kind, key string, params map[string]string) error {
	if severity != "warning" && severity != "critical" {
		return errors.New("acmestore: not a severity of the issuer")
	}
	if !alertKind(kind) {
		return errors.New("acmestore: not an alert kind of the issuer")
	}
	pr, err := paramsOf(params)
	if err != nil {
		return err
	}
	k := closed.NewKey(alertKey(key))
	return p.do(ctx, func(g store.GlobalTx) error {
		_, err := g.AlertOnce(severity, kind, k, pr)
		return err
	})
}

// Close implements acme.Store.
func (p *PG) Close(ctx context.Context, kind, key string) error {
	if !alertKind(kind) {
		return errors.New("acmestore: not an alert kind of the issuer")
	}
	k := closed.NewKey(alertKey(key))
	return p.do(ctx, func(g store.GlobalTx) error {
		_, err := g.WorkerAlertClose(kind, k)
		return err
	})
}

package acme

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Connector is everything the issuer asks of an ACME client library, so that the order and account logic is tested
// against a fake and the library itself against Pebble. The one implementation is lego's (lego.go).
type Connector interface {
	// Directory reads the CA's directory with no account (a throwaway key signs nothing) and returns what 5.2 needs.
	Directory(ctx context.Context, ca CA) (DirInfo, error)
	// Register makes the account of the key, with termsOfServiceAgreed and no e-mail address, with EAB when eab is not
	// nil. It returns the account URL (the kid).
	Register(ctx context.Context, ca CA, key crypto.Signer, eab *EAB) (kid string, err error)
	// Session opens the account for orders. relay answers the dns-01 challenges.
	Session(ctx context.Context, ca CA, key crypto.Signer, kid string, relay Relay) (Session, error)
}

// DirInfo is what the worker reads from a directory.
type DirInfo struct {
	TermsURL    string
	EABRequired bool
}

// EAB is an external account binding (5.2). HMAC is the base64url text the CA hands out. Whoever reads it can register an account under the
// owner's binding, so it is held in a type that no verb and no log prints, and is revealed only to the library's call.
type EAB struct {
	Kid  string
	HMAC secret.String
}

// Relay is the provider of the dns-01 challenge: lego's challenge.Provider and ProviderTimeout, spelled here so that this
// file names no lego type.
type Relay interface {
	Present(ctx context.Context, domain, token, keyAuth string) error
	CleanUp(ctx context.Context, domain, token, keyAuth string) error
	Timeout() (timeout, interval time.Duration)
}

// ObtainRequest is one order at the CA.
type ObtainRequest struct {
	Names []string
	// Key is the new key of the certificate, made by the caller so that this package, and not the library, holds it.
	Key crypto.Signer
	// Profile is the ACME profile; empty for a CA that has none.
	Profile string
	// ReplacesPEM is the chain of the row this order renews, for ARI's `replaces`; empty for none.
	ReplacesPEM string
}

// Session is an opened account.
type Session interface {
	// Obtain runs the order and returns the chain, leaf first.
	Obtain(ctx context.Context, r ObtainRequest) (chainPEM string, err error)
	Revoke(ctx context.Context, chainPEM string, reason RevokeReason) error
	// RenewalStart reads ARI for the leaf of the chain; ok is false when the CA has none.
	RenewalStart(ctx context.Context, chainPEM string) (at time.Time, ok bool, err error)
	// Deactivate deactivates the account at the CA (RFC 8555 7.3.6).
	Deactivate(ctx context.Context) error
}

// FailKind is what a CA's answer means to the issuer. It is closed: the library's own errors are mapped to it once
// (lego.go classify), so no other code reads a CA's text.
type FailKind uint8

// The kinds of failure.
const (
	FailUnreachable FailKind = iota + 1
	FailRateLimited
	FailValidation
	FailTermsNeeded
	FailEABNeeded
	FailRefused
	// FailAlreadyRevoked is the CA's alreadyRevoked on a revocation.
	FailAlreadyRevoked
	// FailAccountMismatch: the CA says the key is not the account's, or that no such account exists (5.2: the thief
	// changed it).
	FailAccountMismatch
	// FailAccountDeactivated: the account is already deactivated.
	FailAccountDeactivated
)

// CAError is a failure of the CA. Type and Detail are the CA's own words, never ours.
type CAError struct {
	Kind   FailKind
	Detail string
	// CADate is the Date header of a refusal, zero when none was read (5.5: a refusal after not_after ends a revocation).
	CADate time.Time
}

func (e *CAError) Error() string { return fmt.Sprintf("acme: the CA answered (kind %d)", e.Kind) }

// codeOf maps a failure to the code of an order.
func codeOf(err error) Code {
	var ce *CAError
	if !errors.As(err, &ce) {
		if errors.Is(err, context.DeadlineExceeded) {
			return CodeUnreachable
		}
		return CodeRefused
	}
	switch ce.Kind {
	case FailUnreachable:
		return CodeUnreachable
	case FailRateLimited:
		return CodeRateLimited
	case FailValidation:
		return CodeValidationFailed
	case FailTermsNeeded:
		return CodeTermsNeeded
	case FailEABNeeded:
		return CodeEABNeeded
	}
	return CodeRefused
}

// detailOf is the CA's detail cut to 300 printable ASCII bytes (3.2 item 2).
func detailOf(err error) string {
	var ce *CAError
	if !errors.As(err, &ce) {
		return ""
	}
	return printable(ce.Detail, MaxErrorDetail)
}

// printable keeps the printable ASCII of s up to n bytes. A character outside it is dropped, so what the CA sent can
// never put a control byte or a multi-byte sequence into a column with a CHECK.
func printable(s string, n int) string {
	out := make([]byte, 0, min(len(s), n))
	for i := 0; i < len(s) && len(out) < n; i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			out = append(out, c)
		}
	}
	return string(out)
}

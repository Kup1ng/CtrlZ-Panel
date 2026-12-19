package acme

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// challengeLabel is the label of a dns-01 challenge (RFC 8555 8.4).
const challengeLabel = "_acme-challenge."

// ChallengeFQDN is the name the TXT value is wanted at for an identifier of the order (5.3 step 2): `_acme-challenge.<domain>`,
// where domain is the identifier without a leading `*.`. For a wildcard order that is `_acme-challenge.<zone>` for the zone
// and for `*.<zone>`, and `_acme-challenge.verify.<zone>` for `*.verify.<zone>`. A panel or admin host is not named here: the
// CA looks up `_acme-challenge.<host>`, which 5.6 CNAMEs to `_acme-challenge.<zone>`, and the nodes answer only names of a live
// zone, so the relay writes the row at the zone's name (newRelay's zone) and not at the host's.
func ChallengeFQDN(domain string) string {
	return challengeLabel + strings.TrimPrefix(strings.ToLower(domain), "*.")
}

// ChallengeValue is the TXT value of a key authorization: base64url, no padding, of its SHA-256 (RFC 8555 8.4). It is 43
// characters, which the CHECK of acme_challenges holds the worker to.
func ChallengeValue(keyAuth string) string {
	sum := sha256.Sum256([]byte(keyAuth))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// NodesNotReadyError is what Present returns when some NS node did not answer the value in time (5.3 step 6). The order
// then goes to waiting_node, and no validation was asked of the CA.
type NodesNotReadyError struct {
	Missing []uuid.UUID
}

func (e *NodesNotReadyError) Error() string {
	return "acme: not every name server node answered the challenge"
}

// errUnwantedName is Present's answer for an identifier outside the order's names.
var errUnwantedName = errors.New("acme: the CA asked for a name outside the order")

// relay is the provider of the dns-01 challenge (5.3 steps 2 to 7). Present inserts the challenge row and waits for the
// hub to say every node of the table answered it; the hub's half is O5. lego's own pre-check is replaced (lego.go), so
// the validation begins when Present returns.
type relay struct {
	orders  Orders
	orderID uuid.UUID
	// allowed are the identifiers the order may be asked about, lower case with no `*.`.
	allowed map[string]bool
	// hostZone is the live zone a panel or admin order's challenge is written into (5.3 step 2); empty for a wildcard order,
	// whose names are in the zone already.
	hostZone string
	now      appclock.Func
	wait     time.Duration
	poll     time.Duration
	// onReady runs when the hub said every node answered, so the order can show that validation begins.
	onReady func(ctx context.Context)
}

func newRelay(o Orders, order Order, zone string, now appclock.Func, poll time.Duration) *relay {
	al := map[string]bool{}
	for _, n := range order.Names {
		al[strings.TrimPrefix(strings.ToLower(n), "*.")] = true
	}
	if poll <= 0 {
		poll = 500 * time.Millisecond
	}
	r := &relay{orders: o, orderID: order.ID, allowed: al, now: appclock.Or(now), wait: NodeWait, poll: poll}
	if order.Kind != certcheck.Wildcard {
		r.hostZone = strings.ToLower(zone)
	}
	return r
}

// Present implements Relay.
func (r *relay) Present(ctx context.Context, domain, _ string, keyAuth string) error {
	domain = strings.TrimPrefix(strings.ToLower(domain), "*.")
	if !r.allowed[domain] {
		return errUnwantedName
	}
	fqdn := ChallengeFQDN(domain)
	if r.hostZone != "" {
		fqdn = ChallengeFQDN(r.hostZone)
	}
	id, err := r.orders.AddChallenge(ctx, NewChallenge{
		OrderID:   r.orderID,
		FQDN:      fqdn,
		Value:     ChallengeValue(keyAuth),
		ExpiresAt: r.now().Add(ChallengeLife),
	})
	if err != nil {
		return err
	}
	deadline := r.now().Add(r.wait)
	for {
		ch, err := r.orders.Challenge(ctx, id)
		if err != nil {
			return err
		}
		if ch.ReadyAt != nil {
			if r.onReady != nil {
				r.onReady(ctx)
			}
			return nil
		}
		if !r.now().Before(deadline) {
			missing, err := r.orders.NodesNotSeen(ctx, id)
			if err != nil {
				return err
			}
			return &NodesNotReadyError{Missing: missing}
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(r.poll):
		}
	}
}

// CleanUp deletes nothing: the challenge expires on the node by itself, and a TXT value is public (5.3 step 7).
func (r *relay) CleanUp(context.Context, string, string, string) error { return nil }

// Timeout is lego's wait for its pre-check, which returns true at once. The interval is lego's one sleep before it.
func (r *relay) Timeout() (time.Duration, time.Duration) { return 30 * time.Second, time.Second }

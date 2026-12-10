package store

import (
	"context"
	"time"

	"github.com/google/uuid"
)

// The hub's side of the ACME relay (p6-ops 5.3 steps 3 to 5), one transaction each on the control pool. The statements are the GlobalTx methods of
// acme.go, which migration 0117 gives the hub role the grants for: SELECT on challenges and acks, UPDATE of needed and ready_at, INSERT and
// UPDATE of the acks. The hub reads no order and no account.

// HubAcmeChallenges reads the newest open challenges whose name is one of fqdns, at most limit (the hub's 16).
func (s *Store) HubAcmeChallenges(ctx context.Context, now time.Time, fqdns []string, limit int) (out []AcmeChallengeHub, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) (err error) {
		out, err = g.AcmeChallengesForHub(now, fqdns, limit)
		return err
	})
	return out, err
}

// HubAcmeAcks lists what the acks of one challenge say.
func (s *Store) HubAcmeAcks(ctx context.Context, challenge uuid.UUID) (out []AcmeAck, err error) {
	err = s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) (err error) {
		out, err = g.AcmeAcks(challenge)
		return err
	})
	return out, err
}

// HubAcmeAckRecord writes a node's AcmeAck. A challenge that is gone (the worker deleted it between the hub's read and the ack) is a foreign
// key failure, which the caller takes as "nothing to record".
func (s *Store) HubAcmeAckRecord(ctx context.Context, challenge, node uuid.UUID, at time.Time) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error { return g.AcmeAckRecord(challenge, node, at) })
}

// HubAcmeAckSeen writes the time the prober saw the value in the node's answer, over the ack row written at ackedAt and no newer one.
func (s *Store) HubAcmeAckSeen(ctx context.Context, challenge, node uuid.UUID, at, ackedAt time.Time) (ok bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) (err error) {
		ok, err = g.AcmeAckSeen(challenge, node, at, ackedAt)
		return err
	})
	return ok, err
}

// HubAcmeNeeded writes the nodes that must answer a challenge.
func (s *Store) HubAcmeNeeded(ctx context.Context, challenge uuid.UUID, needed []uuid.UUID) error {
	return s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error { return g.AcmeChallengeSetNeeded(challenge, needed) })
}

// HubAcmeReady sets ready_at of a challenge once.
func (s *Store) HubAcmeReady(ctx context.Context, challenge uuid.UUID, at time.Time) (ok bool, err error) {
	err = s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) (err error) {
		ok, err = g.AcmeChallengeReady(challenge, at)
		return err
	})
	return ok, err
}

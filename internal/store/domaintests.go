package store

import (
	"context"
	"net/netip"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
)

// Domain Test rows (docs/specs/p5-analytics.md 10.2). The table is UNLOGGED, so the name a person typed reaches no WAL, replica or base
// backup (3.3 item 5). The tenant asks (insert) and reads its answer; the hub moves the row through queued, sent, done and failed, and
// the worker removes it ten minutes after it was asked.
//
// The two time limits of 10.2 step 6 are read here with the database clock, in the statement that reads the row: a row still queued
// after 5 seconds is a failed test with no_node, one still sent after 10 seconds is failed with timeout. The hub stops sending and
// stops writing results at the same two ages (its statements carry the same intervals), so the row the page reads and the row the hub
// may still change cannot disagree about whether a test has ended.

// MaxRunningDomainTests is how many tests of one tenant may be running (queued or sent, and not past the two ages above) when a new one is
// asked for: 2 (10.2 step 1). It is a cap, so DomainTestCreate decides it inside the INSERT, under the tenant quota lock.
const MaxRunningDomainTests = 2

// The two ages of 10.2 step 6, as SQL intervals so no statement spells them twice.
const (
	domainTestQueuedAge = `interval '5 seconds'`
	domainTestSentAge   = `interval '10 seconds'`
)

// The statement counts the tests that are still running by the same two ages the reads use. source_ip is bound through addrArg, the one
// way the store hands an address to the driver (NULL for none, the unmapped form otherwise).
const qDomainTestCreate = `INSERT INTO ctrlz.domain_tests (tenant_id, endpoint_id, client_label, qname, qtype, source_ip)
SELECT $1::uuid, $2::uuid, $3::text, $4::text, $5::smallint, $6::inet
WHERE NOT ctrlz.cap_reached((SELECT count(*) FROM ctrlz.domain_tests
  WHERE tenant_id = $1 AND ((state = 'queued' AND created_at > now() - ` + domainTestQueuedAge + `)
    OR (state = 'sent' AND created_at > now() - ` + domainTestSentAge + `))), $7::int)
RETURNING id`

// DomainTestNew is a test to ask for. Label is empty for none; Source is the invalid address for none.
type DomainTestNew struct {
	Endpoint uuid.UUID
	Label    string
	QName    string // names.Name.String() of the validated name
	QType    int16  // 1 or 28
	Source   netip.Addr
}

// DomainTestCreate adds a queued test of the tenant unless it already has MaxRunningDomainTests running. A loss is that cap. The
// caller holds QuotaLock, so two requests of one tenant are decided one after the other.
func (t Tx) DomainTestCreate(n DomainTestNew) (uuid.UUID, Won, error) {
	var label *string
	if n.Label != "" {
		label = &n.Label
	}
	var id uuid.UUID
	w, err := wonRow(t.tx.QueryRow(t.ctx, qDomainTestCreate, t.tenant, n.Endpoint, label, n.QName, n.QType, addrArg(n.Source), int32(MaxRunningDomainTests)).Scan(&id))
	if err != nil || !w.Yes() {
		return uuid.Nil, Won{}, err
	}
	return id, w, nil
}

// DomainTestRow is a test as its tenant reads it.
type DomainTestRow struct {
	ID        uuid.UUID
	Endpoint  uuid.UUID
	Label     string
	QName     string
	QType     int16
	State     string // queued, sent, done or failed
	Error     string // empty unless State is failed
	Result    []byte // the stored JSON object of a done test, nil otherwise
	CreatedAt time.Time
}

// The ending of a test the hub did not end in time is part of the read (see the top of the file). result is cast through text so the
// driver hands over the JSON as it is stored.
const qDomainTestGet = `SELECT id, endpoint_id, COALESCE(client_label, ''), qname, qtype,
  CASE WHEN state = 'queued' AND created_at <= now() - ` + domainTestQueuedAge + ` THEN 'failed'
       WHEN state = 'sent' AND created_at <= now() - ` + domainTestSentAge + ` THEN 'failed'
       ELSE state END,
  CASE WHEN state = 'queued' AND created_at <= now() - ` + domainTestQueuedAge + ` THEN 'no_node'
       WHEN state = 'sent' AND created_at <= now() - ` + domainTestSentAge + ` THEN 'timeout'
       ELSE COALESCE(error, '') END,
  CASE WHEN state = 'done' THEN result::text END, created_at
FROM ctrlz.domain_tests WHERE tenant_id = $1 AND id = $2`

// DomainTestGet reads one test of the tenant; found is false for an id that is not the tenant's.
func (t Tx) DomainTestGet(id uuid.UUID) (DomainTestRow, bool, error) {
	var r DomainTestRow
	var result *string
	err := t.tx.QueryRow(t.ctx, qDomainTestGet, t.tenant, id).Scan(&r.ID, &r.Endpoint, &r.Label, &r.QName, &r.QType, &r.State, &r.Error, &result, &r.CreatedAt)
	ok, err := notFound(err)
	if result != nil {
		r.Result = []byte(*result)
	}
	return r, ok, err
}

const qDomainTestClientKnown = `SELECT EXISTS (SELECT 1 FROM ctrlz.clients WHERE tenant_id = $1 AND endpoint_id = $2 AND label = $3)`

// DomainTestClientKnown says whether label names a client of the Endpoint (10.2 step 1: "client is a label of it or absent").
func (t Tx) DomainTestClientKnown(endpoint uuid.UUID, label string) (bool, error) {
	var ok bool
	if err := t.tx.QueryRow(t.ctx, qDomainTestClientKnown, t.tenant, endpoint, label).Scan(&ok); err != nil {
		return false, sanitize(err)
	}
	return ok, nil
}

// ---------------------------------------------------------------------------
// The hub's side: it reads the queued tests of every tenant and writes the answer back. Its two policies (hub_domain_tests_read and
// hub_domain_tests_answer) show it every tenant's rows and let it change state, node_id, result and error only, so a test is named by its
// tenant and id, both read from the row the hub itself selected, and a node never names either.

// HubDomainTest is a queued test as the hub sends it.
type HubDomainTest struct {
	Tenant, ID, Endpoint uuid.UUID
	Label                string
	QName                string
	QType                int16
	Source               netip.Addr // invalid for none
}

// qHubDomainTestsQueued takes the oldest queued test of each tenant that is younger than 5 seconds, the oldest of those first, so one tenant
// that asks faster than the poll costs the others nothing (10.2 step 2: "one of a tenant"). The DISTINCT ON picks by (tenant, age); the
// outer order is by age alone, so a low tenant id gets no precedence.
const qHubDomainTestsQueued = `SELECT tenant_id, id, endpoint_id, COALESCE(client_label, ''), qname, qtype, COALESCE(host(source_ip), '')
FROM (SELECT DISTINCT ON (tenant_id) tenant_id, id, endpoint_id, client_label, qname, qtype, source_ip, created_at
      FROM ctrlz.domain_tests WHERE state = 'queued' AND created_at > now() - ` + domainTestQueuedAge + `
      ORDER BY tenant_id, created_at, id) q
ORDER BY created_at, id LIMIT $1`

// HubDomainTestsQueued reads up to limit tests to send, at most one of each tenant.
func (s *Store) HubDomainTestsQueued(ctx context.Context, limit int) ([]HubDomainTest, error) {
	if limit <= 0 {
		return nil, nil
	}
	var out []HubDomainTest
	err := s.WithGlobal(ctx, TxOpts{ReadOnly: true}, func(g GlobalTx) error {
		out = out[:0]
		rows, err := g.tx.Query(g.ctx, qHubDomainTestsQueued, int32(limit))
		if err != nil {
			return sanitize(err)
		}
		defer rows.Close()
		for rows.Next() {
			var r HubDomainTest
			var src string
			if err := rows.Scan(&r.Tenant, &r.ID, &r.Endpoint, &r.Label, &r.QName, &r.QType, &src); err != nil {
				return sanitize(err)
			}
			if a, err := netip.ParseAddr(src); err == nil {
				r.Source = a.Unmap()
			}
			out = append(out, r)
		}
		return sanitize(rows.Err())
	})
	return out, err
}

const qHubDomainTestSend = `UPDATE ctrlz.domain_tests SET state = 'sent', node_id = $3
WHERE tenant_id = $1 AND id = $2 AND state = 'queued' AND created_at > now() - ` + domainTestQueuedAge

// HubDomainTestSent moves a queued test to sent on node, and says whether it did: a test that another hub took, that the sweep removed or
// that passed its 5 seconds meanwhile is not sent.
func (s *Store) HubDomainTestSent(ctx context.Context, tenant, id, node uuid.UUID) (bool, error) {
	return s.hubDomainTestOne(ctx, func(g GlobalTx) (pgconn.CommandTag, error) {
		return g.tx.Exec(g.ctx, qHubDomainTestSend, tenant, id, node)
	})
}

const qHubDomainTestMove = `UPDATE ctrlz.domain_tests SET node_id = $4
WHERE tenant_id = $1 AND id = $2 AND state = 'sent' AND node_id = $3 AND created_at > now() - ` + domainTestSentAge

// HubDomainTestMoved gives a sent test to another node, when the one chosen first could not take the message (its stream ended between the
// choice and the send). It says whether the row was still the first node's and still running.
func (s *Store) HubDomainTestMoved(ctx context.Context, tenant, id, from, to uuid.UUID) (bool, error) {
	return s.hubDomainTestOne(ctx, func(g GlobalTx) (pgconn.CommandTag, error) {
		return g.tx.Exec(g.ctx, qHubDomainTestMove, tenant, id, from, to)
	})
}

const qHubDomainTestNoNode = `UPDATE ctrlz.domain_tests SET state = 'failed', error = 'no_node'
WHERE tenant_id = $1 AND id = $2 AND state IN ('queued', 'sent')`

// HubDomainTestNoNode ends a test that no connected node could take (10.2 step 2).
func (s *Store) HubDomainTestNoNode(ctx context.Context, tenant, id uuid.UUID) (bool, error) {
	return s.hubDomainTestOne(ctx, func(g GlobalTx) (pgconn.CommandTag, error) {
		return g.tx.Exec(g.ctx, qHubDomainTestNoNode, tenant, id)
	})
}

// qHubDomainTestResult writes a node's answer to the row it was asked on, while that row is still running. The node is part of the
// predicate, so a result reaches only the row that was sent to its own node, and the age is the one the page reads by, so a result that
// came after the page gave up is not written. An error means the test failed with it and has no result; the two are never both set.
const qHubDomainTestResult = `UPDATE ctrlz.domain_tests
SET state = CASE WHEN $4::text = '' THEN 'done' ELSE 'failed' END, error = NULLIF($4::text, ''), result = $5::text::jsonb
WHERE tenant_id = $1 AND id = $2 AND node_id = $3 AND state = 'sent' AND created_at > now() - ` + domainTestSentAge

// HubDomainTestResult stores the answer of node to the test: errCode is the node's error, or empty with result the JSON object of a
// complete answer. It says whether a row took it.
func (s *Store) HubDomainTestResult(ctx context.Context, tenant, id, node uuid.UUID, errCode string, result []byte) (bool, error) {
	var res *string
	if errCode == "" {
		j := string(result)
		res = &j
	}
	return s.hubDomainTestOne(ctx, func(g GlobalTx) (pgconn.CommandTag, error) {
		return g.tx.Exec(g.ctx, qHubDomainTestResult, tenant, id, node, errCode, res)
	})
}

// hubDomainTestOne runs one of the hub's updates and says whether it changed exactly one row. Each caller names its statement in the
// Exec call itself and does not pass the text in: the SQL lints read the text of a call, and a helper that took it would be a call they
// cannot read.
func (s *Store) hubDomainTestOne(ctx context.Context, run func(GlobalTx) (pgconn.CommandTag, error)) (bool, error) {
	var n int64
	err := s.WithGlobal(ctx, TxOpts{}, func(g GlobalTx) error {
		tag, err := run(g)
		n = tag.RowsAffected()
		return sanitize(err)
	})
	return n == 1, err
}

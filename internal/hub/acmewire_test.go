package hub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// acmeDB is the control pool of the ACME relay over one challenge row: it hands the row out for the zone's challenge name and records the
// acks the hub writes.
type acmeDB struct {
	mu    sync.Mutex
	row   store.AcmeChallengeHub
	acked map[uuid.UUID]bool
}

func (a *acmeDB) HubAcmeChallenges(_ context.Context, _ time.Time, fqdns []string, _ int) ([]store.AcmeChallengeHub, error) {
	for _, f := range fqdns {
		if f == a.row.FQDN {
			return []store.AcmeChallengeHub{a.row}, nil
		}
	}
	return nil, nil
}

func (a *acmeDB) HubAcmeAckRecord(_ context.Context, c, n uuid.UUID, _ time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if c == a.row.ID {
		a.acked[n] = true
	}
	return nil
}

func (a *acmeDB) HubAcmeAckSeen(context.Context, uuid.UUID, uuid.UUID, time.Time, time.Time) (bool, error) {
	return false, nil
}
func (a *acmeDB) HubAcmeNeeded(context.Context, uuid.UUID, []uuid.UUID) error { return nil }
func (a *acmeDB) HubAcmeReady(context.Context, uuid.UUID, time.Time) (bool, error) {
	return false, nil
}

// O5-r1-2: the relay is built by the node hub from its own dependencies, so a dropped SetSender, a wrong tee or a condition that stops being
// true leaves every unit test of hubacme green and every wildcard order in waiting_node. This builds the hub the way main does, with a live zone
// and one open challenge row, and follows the whole path over a real Control stream: the node is sent the challenge (Opened or the first pass),
// answers with an AcmeAck, and the ack comes out as a row in the control pool (Offer through the intake, then the pass).
func TestTheHubWiresTheAcmeRelayToTheControlStream(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	var fdb *fakeDB
	fail := &failDB{}
	const zoneName = "dns.example.ir"
	ch := &acmeDB{acked: map[uuid.UUID]bool{}}
	ch.row = store.AcmeChallengeHub{
		AcmeChallenge: store.AcmeChallenge{ID: uuid.New(), OrderID: uuid.New(), FQDN: "_acme-challenge." + zoneName, ExpiresAt: time.Now().Add(time.Hour)},
		Value:         strings.Repeat("A", 43),
	}
	pre := func(d *fakeDB) { fdb = d; d.zones = store.HubZones{DNSZone: zoneName} }
	mod := func(d *hub.Deps) {
		d.Next = nil
		d.Stores.Stream, d.Stores.Transfer, d.Stores.Lease = fdb, fdb, fdb
		d.Stores.View, d.Stores.Eval = fdb, fail
		d.Stores.Acme = ch
		d.PolicyKeyPEM = secret.NewBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		d.ArtifactsDir = t.TempDir()
	}
	h := newHarnessMod(t, pre, mod)
	e := h.enrol()
	client := hubv1.NewNodeHubClient(h.dial(e.cert))
	ctx, cancel := context.WithTimeout(context.Background(), 40*time.Second)
	defer cancel()

	var sawChallenge bool
	for !sawChallenge {
		if ctx.Err() != nil {
			t.Fatal("the node was never sent the challenge")
		}
		st, err := client.Control(ctx)
		if err != nil {
			t.Fatal(err)
		}
		_ = st.Send(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: &hubv1.Heartbeat{NodeTime: h.clk.Now().Unix(), NodeVersion: "1", BlobMajorMax: 1}}})
		for !sawChallenge {
			m, err := st.Recv()
			if err != nil {
				time.Sleep(100 * time.Millisecond) // the stream is refused until the start event has committed
				break
			}
			if c := m.GetAcmeChallenge(); c != nil {
				if string(c.GetTokenId()) != string(ch.row.ID[:]) || c.GetFqdn() != ch.row.FQDN || c.GetValue() != ch.row.Value {
					t.Fatalf("the challenge on the wire is not the row")
				}
				sawChallenge = true
				_ = st.Send(&hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: c.GetTokenId()}}})
			}
		}
		if sawChallenge {
			// The stream stays open until the row is written, as a node's does.
			for {
				ch.mu.Lock()
				n := len(ch.acked)
				ch.mu.Unlock()
				if n == 1 {
					return
				}
				if ctx.Err() != nil {
					t.Fatal("the ack never reached the control pool")
				}
				time.Sleep(50 * time.Millisecond)
			}
		}
	}
}

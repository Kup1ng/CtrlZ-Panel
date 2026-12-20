package hubnodes

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testwait"
)

// rowReader answers one node row.
type rowReader struct {
	row   store.HubNode
	found bool
}

func (r rowReader) HubNodeLoad(context.Context, uuid.UUID) (store.HubNode, bool, error) {
	return r.row, r.found, nil
}

// adoptions records the writes of HubAdoptSerial.
type adoptions struct {
	mu  sync.Mutex
	got []string
}

func (a *adoptions) HubAdoptSerial(_ context.Context, _ uuid.UUID, spki []byte, serial string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.got = append(a.got, serial)
	return nil
}

func (a *adoptions) n() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.got)
}

func certOf(spkiByte byte, serial int64) *x509.Certificate {
	return &x509.Certificate{RawSubjectPublicKeyInfo: []byte{spkiByte}, SerialNumber: big.NewInt(serial), NotAfter: time.Now().Add(time.Hour)}
}

func spkiOf(b byte) []byte { h := sha256.Sum256([]byte{b}); return h[:] }

// TestARowWithNoSerialAcceptsTheKeyHolder (P4 4.4, p7-admin-ops 9.7): after a restore cleared both serials a certificate that passes every other check is
// accepted, whatever its serial; any one check that fails still refuses it, and a row that has a serial is judged by it as before.
func TestARowWithNoSerialAcceptsTheKeyHolder(t *testing.T) {
	cert := certOf(2, 0x77) // serial text "77"
	row := func(status, serial, prev string, spki byte) store.HubNode {
		return store.HubNode{Status: status, SPKI: spkiOf(spki), CertSerial: serial, PrevCertSerial: prev}
	}
	for _, c := range []struct {
		name  string
		n     store.HubNode
		found bool
		want  bool
	}{
		{"no serial, its key", row("active", "", "", 2), true, true},
		{"no serial, another key", row("active", "", "", 3), true, false},
		{"no serial, revoked", row("revoked", "", "", 2), true, false},
		{"no serial, pending", row("pending", "", "", 2), true, false},
		{"no serial, no row", store.HubNode{}, false, false},
		{"another serial is current", row("active", "11", "", 2), true, false},
		{"this serial is current", row("active", "77", "", 2), true, true},
		{"this serial is the previous one", row("active", "11", "77", 2), true, true},
		{"only a previous serial that is another", row("active", "", "11", 2), true, false},
	} {
		if got := valid(c.n, c.found, cert); got != c.want {
			t.Errorf("%s: valid = %v, want %v", c.name, got, c.want)
		}
	}
}

// TestTheFirstCertificateAfterARestoreIsWritten: the check at open accepts a row with no serial and writes the serial it saw, once and only for such a row;
// a row that has a serial is never written, and a refused certificate writes nothing.
func TestTheFirstCertificateAfterARestoreIsWritten(t *testing.T) {
	node := uuid.New()
	run := func(row store.HubNode, cert *x509.Certificate) (*adoptions, error) {
		ad := &adoptions{}
		c := &Checker{Open: rowReader{row: row, found: true}, Adopt: ad}
		ctx := hubnet.WithIdentity(context.Background(), hubnet.Identity{Node: true, NodeID: node, Cert: cert})
		_, err := c.CheckOpen(ctx, "/ctrlz.hub.v1.NodeHub/Control")
		return ad, err
	}
	ad, err := run(store.HubNode{Status: "active", SPKI: spkiOf(2)}, certOf(2, 0x77))
	if err != nil {
		t.Fatalf("a row with no serial: %v", err)
	}
	testwait.Until(t, 2*time.Second, "the serial is written", func() bool { return ad.n() == 1 })
	if ad.got[0] != "77" {
		t.Fatalf("written %q, want the presented serial 77", ad.got[0])
	}

	ad, err = run(store.HubNode{Status: "active", SPKI: spkiOf(2), CertSerial: "77"}, certOf(2, 0x77))
	if err != nil {
		t.Fatal(err)
	}
	if testwait.Holds(100*time.Millisecond, 10*time.Millisecond, func() bool { return ad.n() != 0 }) {
		t.Fatal("a row that has a serial was written")
	}

	ad, err = run(store.HubNode{Status: "active", SPKI: spkiOf(3)}, certOf(2, 0x77))
	if err == nil {
		t.Fatal("another key was accepted")
	}
	if testwait.Holds(100*time.Millisecond, 10*time.Millisecond, func() bool { return ad.n() != 0 }) {
		t.Fatal("a refused certificate was written")
	}
}

// TestTheRecheckKeepsAStreamOfARowWithNoSerial: the 60-second check does not end the stream that the check at open let in, but still ends one whose serial
// the row does not accept.
func TestTheRecheckKeepsAStreamOfARowWithNoSerial(t *testing.T) {
	reg := NewRegistry()
	node := uuid.New()
	now := time.Now()
	ctxA, cancelA := context.WithCancel(context.Background())
	defer cancelA()
	defer reg.Add(node, "m", spkiOf(2), "77", now.Add(time.Hour), reg.Gen(), cancelA)()
	rc := &Rechecker{Reg: reg, Nodes: rowReader{row: store.HubNode{Status: "active", SPKI: spkiOf(2)}, found: true}, Now: func() time.Time { return now }}
	if n := rc.Pass(context.Background()); n != 0 || cancelled(ctxA.Done()) {
		t.Fatalf("the pass ended %d streams of a row with no serial", n)
	}
	rc.Nodes = rowReader{row: store.HubNode{Status: "active", SPKI: spkiOf(2), CertSerial: "11"}, found: true}
	if n := rc.Pass(context.Background()); n != 1 || !cancelled(ctxA.Done()) {
		t.Fatalf("the pass ended %d streams after another serial was written, want 1", n)
	}
}

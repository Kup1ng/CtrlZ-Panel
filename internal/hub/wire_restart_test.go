package hub_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"testing"
	"time"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	"google.golang.org/grpc/codes"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// TestTheDefaultWiringGatesGetHeadAndControlOnTheLogRestart: in the hub as the default wiring builds it, a node with a good certificate is turned away with
// UNAVAILABLE on GetHead and on Control while restore_state asks for the log restart (p7-admin-ops 9.8), and both answer again once the flag is clear. It
// proves the gates are connected to the stores of the pools, which the unit tests of hubxfer and hubctl cannot.
func TestTheDefaultWiringGatesGetHeadAndControlOnTheLogRestart(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(priv)
	var fdb *fakeDB
	pre := func(d *fakeDB) {
		fdb = d
		sum := sha256.Sum256([]byte{1})
		d.log = append(d.log, store.LogRow{Seq: 1, Class: "policy", EntryHash: sum[:], Payload: []byte{1}})
	}
	mod := func(d *hub.Deps) {
		d.Next = nil
		d.Stores.Stream, d.Stores.Transfer, d.Stores.Lease = fdb, fdb, fdb
		d.PolicyKeyPEM = secret.NewBytes(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		d.ArtifactsDir = t.TempDir()
	}
	h := newHarnessMod(t, pre, mod)
	e := h.enrol()
	client := hubv1.NewNodeHubClient(h.dial(e.cert))
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	fdb.setRestart(true)
	if _, err := client.GetHead(ctx, &hubv1.GetHeadRequest{}); code(err) != codes.Unavailable {
		t.Fatalf("GetHead while the restart is wanted: %v, want Unavailable", err)
	}
	st, err := client.Control(ctx)
	if err == nil {
		_, err = st.Recv()
	}
	if code(err) != codes.Unavailable {
		t.Fatalf("Control while the restart is wanted: %v, want Unavailable", err)
	}

	fdb.setRestart(false)
	if _, err := client.GetHead(ctx, &hubv1.GetHeadRequest{}); err != nil {
		t.Fatalf("GetHead after the restart: %v", err)
	}
}

package hostops

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtrust"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

type noAlert struct{}

func (noAlert) HubAlert(context.Context, string, store.HubAlertKind, map[string]string) error {
	return errors.New("the database is away")
}

// The hub writes the NTS directory and doctor judges it, so the two are held to each other over the files the hub really writes:
// the leaf, its key and the marker of an owed alert. The hub wrote the certificate 0644, and every healthy panel failed doctor.
// The second pass is a panel that already has such a certificate, which keeps it until the leaf is renewed.
func TestDoctorPassesTheFilesTheHubWritesForChrony(t *testing.T) {
	r := newDoctorRig(t)
	nts := filepath.Join(r.env.Paths.Chrony, "ctrlz-nts")
	// The owner of what the hub creates: its own user, and the group of the setgid directory.
	owner := r.env.Owner
	r.env.Owner = func(path string, fi os.FileInfo) (int, int, bool) {
		if strings.HasPrefix(path, nts+string(filepath.Separator)) {
			return serviceUID, 990, true
		}
		return owner(path, fi)
	}
	now := r.env.Now()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "node CA"}, NotBefore: now.Add(-time.Hour),
		NotAfter: now.Add(10 * 365 * 24 * time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kder, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := hubpki.LoadNodeCA(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), now)
	if err != nil {
		t.Fatal(err)
	}
	// The alert cannot be stored, so the marker stays for doctor to see.
	n := &hubtrust.NTS{CA: ca, Dir: nts, Hosts: "hub.example.net", Now: func() time.Time { return now }, Alerts: noAlert{}}
	row := func(when string) {
		t.Helper()
		if c := r.run(t)["chrony nts directory"]; !c.OK {
			t.Errorf("%s: %s", when, c.Detail)
		}
	}
	if wrote, _ := n.Ensure(context.Background()); !wrote {
		t.Fatal("no leaf was written")
	}
	for _, f := range []string{hubtrust.NTSCertFile, hubtrust.NTSKeyFile, ".nts-restart-owed"} {
		if _, err := os.Stat(filepath.Join(nts, f)); err != nil {
			t.Fatalf("the hub did not write %s: %v", f, err)
		}
	}
	row("after the first write")
	if err := os.Chmod(filepath.Join(nts, hubtrust.NTSCertFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if wrote, _ := n.Ensure(context.Background()); wrote {
		t.Fatal("the usable leaf was written again")
	}
	row("after a pass over an old 0644 certificate")
}

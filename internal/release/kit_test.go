package release

import (
	"crypto/ed25519"
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// testNow is the clock of every test: a fixed day, so nothing here depends on the date it runs.
var testNow = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

const far = int64(1) << 40

// kit is a test trust root: keys 0 and 1 are the offline root keys that sign code (bundle role, 2 of 3 would
// be the real shape; 2 of 2 is enough to show a threshold), key 2 is the policy key, key 3 the catalog key.
type kit struct {
	priv     []ed25519.PrivateKey
	rootPath string
}

func newKit(t *testing.T) *kit {
	t.Helper()
	k := &kit{}
	var pub []*signv1.PublicKey
	for i := 0; i < 4; i++ {
		p, pr, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		pub = append(pub, &signv1.PublicKey{KeyId: manifest.KeyID(p), Ed25519: p})
		k.priv = append(k.priv, pr)
	}
	root := &signv1.Root{Version: 1, ExpiresAt: far, Keys: pub, Threshold: 2,
		RootKeyIds: [][]byte{pub[0].KeyId, pub[1].KeyId},
		Roles: []*signv1.RoleGrant{
			{Role: signv1.Role_ROLE_BUNDLE, KeyIds: [][]byte{pub[0].KeyId, pub[1].KeyId}, Threshold: 2, ExpiresAt: far},
			{Role: signv1.Role_ROLE_POLICY, KeyIds: [][]byte{pub[2].KeyId}, Threshold: 1, ExpiresAt: far},
			{Role: signv1.Role_ROLE_CATALOG, KeyIds: [][]byte{pub[3].KeyId}, Threshold: 1, ExpiresAt: far},
		}}
	raw, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	k.rootPath = filepath.Join(t.TempDir(), "root.json")
	if err := os.WriteFile(k.rootPath, raw, 0o644); err != nil {
		t.Fatal(err)
	}
	return k
}

// sign reads the unsigned manifest of dir, signs it with the keys and writes dir/manifest.json, as the offline
// signing step does.
func (k *kit) sign(t *testing.T, dir string, signers ...int) {
	t.Helper()
	env, err := readEnvelope(UnsignedPath(dir))
	if err != nil {
		t.Fatal(err)
	}
	for _, i := range signers {
		pub := k.priv[i].Public().(ed25519.PublicKey)
		env.Signatures = append(env.Signatures, &signv1.Signature{
			KeyId: manifest.KeyID(pub), Sig: ed25519.Sign(k.priv[i], manifest.SigningInput(env.PayloadType, env.Payload)),
		})
	}
	raw, err := protojson.Marshal(env)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ManifestFile), raw, 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeTree makes files under a new directory and returns it.
func writeTree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for p, c := range files {
		full := filepath.Join(dir, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(c), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// buildXray builds a one-file bundle of a kind signed by the bundle role and returns its directory.
func buildKind(t *testing.T, kind signv1.Kind, files map[string]string) string {
	t.Helper()
	src := writeTree(t, files)
	in, err := CollectDir(src)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "bundle")
	now := testNow.Unix()
	_, err = BuildDir(out, Params{Kind: kind, Version: manifest.VersionNumber(now), MinVersion: 1,
		CreatedAt: now, ExpiresAt: ExpiryFor(kind, now), Tag: "t"}, in)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

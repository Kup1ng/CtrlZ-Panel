package hubctl

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"time"

	"github.com/google/uuid"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// BlockKeySender answers a node's BlockKeyRequest (p4b-proxy 10.3): it signs the short-lived intermediate of an account under the
// stored root, seals its key to the node's own key and puts the bundle on the node's stream. The key of the intermediate is made per
// issue and dropped at once; nothing about the account, the key or the bundle is logged.
type BlockKeySender struct {
	Server *Server
	Auth   *hubblock.Authority
	Now    func() time.Time
	// Load is where the fresh read of the node's row of Send is made. The request comes from the outside path, which has its own
	// pool so that a flood of these messages cannot reach any other (11); the Control server's pool is two connections that every
	// node's config pass shares. Nil reads on the Control server's store, which is correct and only shares that pool.
	Load ConfigLoader
}

// ConfigLoader reads the rows of one node's NodeConfig. *store.Store is one, whichever pool it was opened on.
type ConfigLoader interface {
	HubConfigLoad(ctx context.Context, id uuid.UUID) (store.HubConfigRead, error)
}

// Present says spki is the digest of the root key this hub derives for the tenant: a row written under another block_root_key waits
// for the pass of the roots (hubblock.Roots.Start) and gets no intermediate meanwhile.
func (b *BlockKeySender) Present(tenant uuid.UUID, spki []byte) bool {
	want, err := b.Auth.RootSPKI(tenant)
	return err == nil && bytes.Equal(want, spki)
}

// errNoStream is returned when the node has no open stream or its row no longer allows one.
var errNoStream = errors.New("hubctl: no usable stream for the node")

// Send builds and queues the bundle. The caller has judged the pair rule and read the root; here the node's own standing is judged
// again from a fresh read (G2: active, and the key of the stream is the row's), so a node revoked a moment ago gets nothing.
func (b *BlockKeySender) Send(ctx context.Context, node, tenant uuid.UUID, rootDER []byte) error {
	s := b.Server
	if s == nil {
		return errNoStream
	}
	s.mu.Lock()
	ss := s.sessions[node]
	s.mu.Unlock()
	if ss == nil || ss.pub == nil {
		return errNoStream
	}
	now := b.Now()
	// The cached read of the last 5 s would still call a node active for up to that long after its revocation committed, and an
	// intermediate is the one thing a revoked node must not be given. Send therefore does not use the shared cache at all, not even
	// after clearing it: a config pass of the same node may have a read in flight that began before the revocation, and it writes
	// its result into the cache when it ends, which would put a stale "active" back between a reset and a read here (B7-r2-3). The
	// request is limited per node and Endpoint before it gets here, so this costs one read for each answer and no more.
	rctx, cancel := context.WithTimeout(ctx, readTimeout)
	defer cancel()
	var load ConfigLoader = s.cfg.Store
	if b.Load != nil {
		load = b.Load
	}
	r, err := load.HubConfigLoad(rctx, node)
	if err != nil {
		return err
	}
	if !r.Found || r.Status != "active" || string(r.SPKI) != string(ss.spki) {
		return errNoStream
	}
	// What the intermediate must not be able to sign: the live zones, every name of our own web hosts, the claim host among them, and (by the
	// authority) every IP range. It is the list the node is told in NodeConfig.panel_hostnames and requires excluded.
	excluded := append(s.cfg.Config.Zones(r), s.cfg.Config.WebHosts(r)...)
	im, err := b.Auth.IssueIntermediate(tenant, rootDER, excluded, now)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(im.Key)
	if err != nil {
		return errors.New("hubctl: the intermediate key cannot be encoded")
	}
	sealed, err := Seal(ss.pub, keyDER)
	clear(keyDER)
	if err != nil {
		return err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: im.DER}), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.Raw})...)
	msg := &hubv1.CertBundle{
		Kind: signv1.Kind_KIND_CERTS, WrappedKey: sealed, ChainPem: chain, NotAfter: im.NotAfter.Unix(),
		Use: hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE, AccountHash: identity.AccountHash(tenant[:]), BlockRootEpoch: b.Auth.Epoch(),
	}
	if err := wire.ValidateCertBundle(msg); err != nil {
		return err
	}
	if !ss.put(&hubv1.HubMessage{Body: &hubv1.HubMessage_CertBundle{CertBundle: msg}}, false) {
		return errNoStream
	}
	return nil
}

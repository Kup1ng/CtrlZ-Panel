package hub

import (
	"context"
	"errors"
	"fmt"
	"io/fs"

	"github.com/google/uuid"
	"google.golang.org/grpc"

	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/compiler"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubacme"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubblock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubcatalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubctl"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubdomtest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubinstall"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubsign"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtel"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubxfer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/intakeseal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// nodeHub is the NodeHub server of the hub for every method but RenewCert: the Control stream (hubctl) and the transfer
// RPCs (hubxfer). It forwards by name and embeds nothing, because two embedded servers that both define Control would make
// the method ambiguous and leave the type without it. The uploads of 5.3 and 5.4 are the Unimplemented ones until built.
type nodeHub struct {
	hubv1.UnimplementedNodeHubServer
	ctl  *hubctl.Server
	xfer *hubxfer.Service
	// tel is the intake of 5.3 and 5.4; nil where the telemetry stores are not given (tests), and the uploads then answer Unimplemented.
	tel *hubtel.Telemetry
}

func (n *nodeHub) Control(s grpc.BidiStreamingServer[hubv1.NodeMessage, hubv1.HubMessage]) error {
	return n.ctl.Control(s)
}

func (n *nodeHub) GetHead(c context.Context, r *hubv1.GetHeadRequest) (*signv1.Envelope, error) {
	return n.xfer.GetHead(c, r)
}

func (n *nodeHub) FetchEntries(r *hubv1.FetchEntriesRequest, s grpc.ServerStreamingServer[hubv1.StoredEntry]) error {
	return n.xfer.FetchEntries(r, s)
}

func (n *nodeHub) FetchBlob(r *hubv1.FetchBlobRequest, s grpc.ServerStreamingServer[hubv1.BlobChunk]) error {
	return n.xfer.FetchBlob(r, s)
}

func (n *nodeHub) GetSnapshot(r *hubv1.GetSnapshotRequest, s grpc.ServerStreamingServer[hubv1.BlobChunk]) error {
	return n.xfer.GetSnapshot(r, s)
}

func (n *nodeHub) FetchBundle(r *hubv1.FetchBundleRequest, s grpc.ServerStreamingServer[hubv1.BlobChunk]) error {
	return n.xfer.FetchBundle(r, s)
}

func (n *nodeHub) ReportActivity(s grpc.BidiStreamingServer[telemetryv1.ActivityBatch, telemetryv1.Ack]) error {
	if n.tel == nil {
		return n.UnimplementedNodeHubServer.ReportActivity(s)
	}
	return n.tel.ReportActivity(s)
}

func (n *nodeHub) UploadCounters(s grpc.BidiStreamingServer[telemetryv1.CountersBatch, telemetryv1.Ack]) error {
	if n.tel == nil {
		return n.UnimplementedNodeHubServer.UploadCounters(s)
	}
	return n.tel.UploadCounters(s)
}

func (n *nodeHub) UploadLogs(s grpc.BidiStreamingServer[telemetryv1.LogBatch, telemetryv1.Ack]) error {
	if n.tel == nil {
		return n.UnimplementedNodeHubServer.UploadLogs(s)
	}
	return n.tel.UploadLogs(s)
}

// nodeHub builds the Control stream, the transfer service and what they stand on. It fails closed: a policy key that does not
// parse, a proof key too short for the validator, an artifacts directory that cannot be opened, all stop the start, so a hub that
// runs signs and serves.
func (h *Hub) nodeHub(install *hubinstall.Handler) (hubv1.NodeHubServer, error) {
	d := h.deps
	if d.Stores.Stream == nil || d.Stores.Transfer == nil || d.Stores.Lease == nil {
		return nil, errors.New("hub: the control, transfer and lease stores are not given")
	}
	signer, err := hubsign.Parse(d.PolicyKeyPEM.Reveal())
	if err != nil {
		return nil, err
	}
	arts, err := compiler.NewDirArtifacts(d.ArtifactsDir)
	if err != nil {
		return nil, err
	}
	// The catalogue's tables (p6-catalog 11.2): served on FetchBlob from their own volume, which the worker writes and the hub reads through one os.Root.
	// Without a directory or a store the hub serves none, and a node that is told of a catalogue asks for its files in vain (hubxfer: NotFound).
	if d.CatalogDir != "" && d.Stores.Catalog != nil {
		h.catalog = hubcatalog.New(hubcatalog.Config{Store: d.Stores.Catalog, Dir: d.CatalogDir, Log: d.Log})
	}
	h.lease = hubctl.NewLease(d.Stores.Lease, uuid.NewString(), d.Now, d.Log)
	tr := hubctl.NewTrackers(d.Now)
	h.trackers, h.arts = tr, arts
	intake := d.Intake
	wild := d.Wildcards
	if wild == nil && d.Stores.Wildcards != nil && !d.WildcardKeyPEM.IsZero() {
		if err := intakeseal.CheckPrivateKey(d.WildcardKeyPEM.Reveal()); err != nil {
			return nil, errors.New("hub: the wildcard intake key is not an X25519 private key in PEM")
		}
		h.publicRoots = d.WildcardRoots
		if h.publicRoots == nil {
			h.publicRoots = certcheck.EmbeddedRoots()
		}
		uw := hubctl.NewUploadedWildcards(d.Stores.Wildcards, d.WildcardKeyPEM, d.Now).WithRoots(h.publicRoots)
		if d.Stores.Telemetry != nil {
			uw.WithAlerts(d.Stores.Telemetry)
		}
		wild = uw
	}
	// The block page roots (10.3): with no block_root_key the hub has none and every node is told an empty epoch.
	var blockEpoch []byte
	var blockKeys *hubctl.BlockKeySender
	if !d.BlockRootKey.IsZero() {
		auth, err := hubblock.New(d.BlockRootKey.Reveal())
		if err != nil {
			return nil, errors.New("hub: block_root_key is not 32 bytes")
		}
		blockEpoch = auth.Epoch()
		blockKeys = &hubctl.BlockKeySender{Auth: auth, Now: d.Now}
		// The fresh read of an answer goes on the outside pool, where the request came in (11).
		if l, ok := d.Stores.Outside.(hubctl.ConfigLoader); ok {
			blockKeys.Load = l
		}
		if rs, ok := d.Stores.Control.(hubblock.RootStore); ok {
			h.roots = &hubblock.Roots{Auth: auth, Store: rs, Now: d.Now, Log: d.Log}
		}
	}
	chain, err := rootChain(d.TrustDir)
	if err != nil {
		return nil, err
	}
	dir, eval := h.logView(d, signer)
	// The analytics ingest (P5): its keys and the public half every NodeConfig carries. A key that does not parse stops the start, so a hub
	// that runs seals and opens with the key it says it has.
	var spoolPub []byte
	var ingest hubtel.Ingest
	if d.Ingest != nil && d.Stores.Ingest != nil {
		cur, prev, pub, err := d.Ingest.spoolKeys()
		if err != nil {
			return nil, err
		}
		spoolPub = pub
		if d.Stores.Tel != nil && h.view != nil {
			if h.ingest, err = h.buildIngest(d, cur, prev); err != nil {
				return nil, err
			}
			ingest = h.ingest
		}
	}
	if d.Stores.Tel != nil {
		cfg := hubtel.Config{
			Trackers: tr, Store: d.Stores.Tel, Outside: d.Stores.Outside, Directory: dir, Ingest: ingest, Now: d.Now, Log: d.Log,
			FreeOn:          func() bool { return h.feed != nil && h.feed.FreeOn() },
			CatalogReleased: h.catalogReleased,
			Live:            keeperNodes{h}.Members,
			Head:            h.logHead,
		}
		if blockKeys != nil {
			cfg.BlockKeys = blockKeys
		}
		// Only where the log view is the pair rule of the uploads; a directory given from outside says nothing of its own readiness.
		if h.view != nil && d.Directory == nil {
			cfg.Ready = h.viewReady
		}
		h.tel = hubtel.New(cfg)
		if intake == nil {
			intake = h.tel
		}
	}
	// The Domain Test of P5 10.2 reads the results of the Control stream beside the telemetry. It needs the log view (the pair of an Endpoint) and
	// the domain-test pool; a hub without either takes no test and its poll never starts.
	if d.Stores.DomainTest != nil && h.view != nil {
		h.dt = hubdomtest.New(hubdomtest.Config{Store: d.Stores.DomainTest, Router: domainTestRouter{h}, Lease: h.lease, Now: d.Now, Log: d.Log})
		if intake == nil {
			intake = h.dt
		} else {
			intake = teeIntake{intake, h.dt}
		}
	}
	// The ACME relay of p6-ops 5.3 reads the AcmeAck of the Control stream beside the telemetry, and needs the log view for the latest table. Its
	// prober is the one wireFailover builds after the Control server, so it is reached through acmeProber.
	if d.Stores.Acme != nil && h.view != nil && h.fail != nil {
		h.acme = hubacme.New(hubacme.Config{
			Store: d.Stores.Acme, Prober: acmeProber{h}, Zones: func() []string { return h.zones.live(d) },
			Table: domainTestRouter{h}.table, Now: d.Now, Log: d.Log,
		})
		if intake == nil {
			intake = h.acme
		} else {
			intake = teeIntake{intake, h.acme}
		}
	}
	h.feed = &hubctl.Feed{St: d.Stores.Stream, Roll: h.Roll, Log: d.Log, Now: d.Now}
	h.wireRole(d)
	decider := &hubctl.LeaseDecider{Lease: h.lease, Trackers: tr, Eval: eval, Streams: func() int { return h.ctl.Streams() }}
	// The gates of p7-admin-ops 9.8: GetHead is read on the transfer pool. A new Control stream's is a check at open (L3), so it is read on
	// the pool of those checks (openGate). The same flag holds the feed back, which reads it on the control pool, as it reads the log.
	var xferGate *restartGate
	if g, ok := gateOf(d.Stores.Stream); ok {
		h.feed.Wanted = g.LogRestartWanted
	}
	if g, ok := gateOf(d.Stores.Transfer); ok {
		xferGate = &g
	}
	ctlCfg := hubctl.Config{
		Roll: h.Roll, Store: d.Stores.Stream, Decider: decider, Trackers: tr, Free: h.feed, Intake: intake, Now: d.Now, Log: d.Log,
		Certs:     hubctl.NewCerts(h.CAs, wild, d.Now),
		Role:      h.role,
		Config:    &hubctl.ConfigBuilder{Now: d.Now, BlockRootEpoch: blockEpoch, SpoolPublicKey: spoolPub, RootChain: chain, PanelHost: d.PanelHost, AdminHost: d.AdminHost},
		Accepting: h.accepting, Opened: h.opened, HeadSent: h.headSent, WriterHook: d.WriterHook,
	}
	if g, ok := gateOf(d.Stores.L3); ok {
		ctlCfg.Restart = openGate{g} // set only when there is one, so that the interface is nil where there is none
	}
	h.ctl = hubctl.New(ctlCfg)
	if blockKeys != nil {
		blockKeys.Server = h.ctl
	}
	if h.dt != nil {
		h.dt.SetSender(h.ctl)
	}
	if h.acme != nil {
		h.acme.SetSender(h.ctl)
	}
	h.wireFailover(d)
	h.feed.OnFreeOff = h.ctl.FreeOff
	xferSvc := hubxfer.Service{Log: d.Stores.Transfer, Bounds: h.Roll, Files: arts, Catalog: h.catalogFiles(), Bundles: install, Wanted: d.Stores.Wanted, Signer: signer, Deciding: h.lease.Held, Now: d.Now, Logger: d.Log}
	if xferGate != nil {
		xferSvc.Restart = xferGate
	}
	xfer := hubxfer.New(xferSvc)
	return &nodeHub{ctl: h.ctl, xfer: xfer, tel: h.tel}, nil
}

// rootChain reads NodeConfig.root_chain from the trust directory once, at the start (p6-ops 4.2 step 3): a root install changes that directory
// and recreates the hub, so the chain is read as often as it changes. A directory that has no root.json yet is a hub that was started before the
// first install, and it sends no chain; any other fault stops the start, because a hub must not run on a trust directory it reads half of.
func rootChain(trustDir string) ([][]byte, error) {
	if trustDir == "" {
		return nil, nil
	}
	chain, err := trust.LoadChain(trustDir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("hub: the root chain: %w", err)
	}
	return chain, nil
}

package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"strconv"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubingest"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// HubConfig is the node port of the hub role (p4-nodes 3.3, 5.1). It is on when CTRLZ_HUB_HOST is set; a hub
// with none serves the health mux alone, as it did before P4, and every other file variable is then refused,
// so a half-configured hub cannot start looking like a whole one.
//
//	CTRLZ_HUB_HOST            the names and addresses of the hub leaf, comma separated (the install command's host); the admin
//	                          role reads it too, for that command, and no other variable of this list
//	CTRLZ_HUB_LISTEN          the node port, default 0.0.0.0:9443
//	CTRLZ_NODE_CA_KEY_FILE    the node CA key (PKCS#8 PEM)
//	CTRLZ_NODE_CA_PEM_FILE    the node CA certificate
//	CTRLZ_HUB_TLS_KEY_FILE    the key of the hub's leaf, whose SPKI the nodes pin
//	CTRLZ_ZONE_CA_KEY_FILE    the zone CA key
//	CTRLZ_HUB_PUBLIC_DIR      the volume hub_tls.spki is written to
//	CTRLZ_BUNDLES_DIR         the signed bundles (<kind>/<version>/), read-only; the worker writes it, so the hub reads it through one os.Root
//	CTRLZ_TRUST_DIR           root.json, in a directory no container writes (/etc/ctrlz/trust): never from the bundles directory
//	CTRLZ_POLICY_KEY_FILE     the policy key (Ed25519) that signs heads
//	CTRLZ_WILDCARD_INTAKE_KEY_FILE  the private half of the wildcard intake key (X25519): the one key that opens the private
//	                          key of an uploaded wildcard certificate, so the hub can seal it again for each node (4.3)
//	CTRLZ_HUB_NTS_DIR         optional: where the NTS leaf of the panel host's chrony is written (/etc/chrony/ctrlz-nts on the panel host, p6-ops 3.3; 7.10); unset writes none
//	CTRLZ_HUB_ARTIFACTS_DIR   the blobs and snapshots the compiler wrote, read-only (the worker has CTRLZ_ARTIFACTS_DIR)
//	CTRLZ_HUB_CATALOG_DIR     optional, /srv/ctrlz/catalog: the catalogue tables the worker writes (p6-catalog 3.3), read-only, served to the nodes on FetchBlob through one os.Root
//
// The analytics ingest of P5 (5) is on when CTRLZ_HUB_SPOOL_DIR is set, and then these are required beside it:
//
//	CTRLZ_HUB_SPOOL_DIR       the hub_spool volume: the write-ahead logs, the pieces, the checkpoint
//	CTRLZ_SPOOL_KEY_FILE      spool_key, the X25519 key (PKCS#8 PEM) the node seals its files to
//	CTRLZ_SPOOL_KEY_PREV_FILE spool_key_prev, empty when no rotation is going on
//	CTRLZ_CH_ADDR             the ClickHouse native address, CTRLZ_CH_USER the user (ctrlz_ingest), CTRLZ_CH_PASSWORD_FILE its secret
//	CTRLZ_HUB_WAL_LOGS_MAX    optional: bytes of log WAL for each node, default 12 GiB; CTRLZ_HUB_WAL_COUNTERS_MAX likewise, default 512 MiB
type HubConfig struct {
	Host, Listen                 string
	NodeCAKeyFile, NodeCAPEMFile string
	TLSKeyFile, ZoneCAKeyFile    string
	PublicDir, BundlesDir        string
	TrustDir                     string
	PolicyKeyFile, ArtifactsDir  string
	// CatalogDir is the mount point of the catalogue tables the worker writes (p6-catalog 3.3), read-only here. Optional, /srv/ctrlz/catalog when unset: the
	// Compose file mounts it at that path, so a deployment needs no new variable.
	CatalogDir      string
	WildcardKeyFile string
	// BlockRootKeyFile is optional: the 32 bytes every account's block page root is derived from (p4b-proxy 10.3). A hub without it
	// runs with no block page certificates, and every node is told an empty epoch.
	BlockRootKeyFile             string
	NTSDir                       string // optional
	nodeCAKey, tlsKey, zoneCAKey secret.Bytes
	policyKey, wildcardKey       secret.Bytes
	blockRootKey                 secret.Bytes

	// SpoolDir is the volume of the analytics ingest; empty leaves the ingest off.
	SpoolDir                       string
	SpoolKeyFile, SpoolKeyPrevFile string
	CHAddr, CHUser, CHPasswordFile string
	WALLogsMax, WALCountersMax     int64
	spoolKey, spoolKeyPrev         secret.Bytes
	// chPassword is text, not a key: it is read with the trim every other password file gets (secret.FromFile),
	// because gen-secrets.sh ends the file in a newline and ClickHouse holds the hash of the password without it.
	chPassword secret.String
}

// Analytics says whether the analytics ingest is on.
func (h HubConfig) Analytics() bool { return h.SpoolDir != "" }

// Enabled says whether the node port is on.
func (h HubConfig) Enabled() bool { return h.Host != "" }

const defaultHubListen = "0.0.0.0:9443"

// defaultHubCatalogDir is where Compose mounts the catalogue tables into the hub (p6-catalog 3.3).
const defaultHubCatalogDir = "/srv/ctrlz/catalog"

func loadHubConfig(role Role, getenv Getenv, c *Config) error {
	names := []string{"CTRLZ_HUB_HOST", "CTRLZ_HUB_LISTEN", "CTRLZ_NODE_CA_KEY_FILE", "CTRLZ_NODE_CA_PEM_FILE", "CTRLZ_HUB_TLS_KEY_FILE",
		"CTRLZ_ZONE_CA_KEY_FILE", "CTRLZ_HUB_PUBLIC_DIR", "CTRLZ_BUNDLES_DIR", "CTRLZ_TRUST_DIR", "CTRLZ_POLICY_KEY_FILE", "CTRLZ_HUB_ARTIFACTS_DIR",
		"CTRLZ_WILDCARD_INTAKE_KEY_FILE", "CTRLZ_HUB_NTS_DIR", "CTRLZ_HUB_CATALOG_DIR", "CTRLZ_BLOCK_ROOT_KEY_FILE", "CTRLZ_HUB_SPOOL_DIR", "CTRLZ_SPOOL_KEY_FILE", "CTRLZ_SPOOL_KEY_PREV_FILE",
		"CTRLZ_HUB_WAL_LOGS_MAX", "CTRLZ_HUB_WAL_COUNTERS_MAX"}
	// The admin has its own, smaller set (loadInstallConfig): the host and the two read-only volumes of the
	// install command, and none of the hub's keys.
	if role == RoleAdmin {
		return loadInstallConfig(getenv, c)
	}
	if role != RoleHub {
		for _, n := range names {
			// The worker reads these two as the update engine's directories (Config.BundlesDir), where the hub reads them for the node port.
			if role == RoleWorker && (n == "CTRLZ_BUNDLES_DIR" || n == "CTRLZ_TRUST_DIR") {
				continue
			}
			if getenv(n) != "" {
				return fmt.Errorf("%s is for the hub only", n)
			}
		}
		return nil
	}
	h := HubConfig{Host: getenv("CTRLZ_HUB_HOST")}
	if h.Host == "" {
		for _, n := range names[1:] {
			if getenv(n) != "" {
				return fmt.Errorf("%s is set but CTRLZ_HUB_HOST is not", n)
			}
		}
		return nil
	}
	h.Listen = orDefault(getenv("CTRLZ_HUB_LISTEN"), defaultHubListen)
	h.NodeCAKeyFile, h.NodeCAPEMFile = getenv("CTRLZ_NODE_CA_KEY_FILE"), getenv("CTRLZ_NODE_CA_PEM_FILE")
	h.TLSKeyFile, h.ZoneCAKeyFile = getenv("CTRLZ_HUB_TLS_KEY_FILE"), getenv("CTRLZ_ZONE_CA_KEY_FILE")
	h.PublicDir, h.BundlesDir, h.TrustDir = getenv("CTRLZ_HUB_PUBLIC_DIR"), getenv("CTRLZ_BUNDLES_DIR"), getenv("CTRLZ_TRUST_DIR")
	h.PolicyKeyFile, h.ArtifactsDir = getenv("CTRLZ_POLICY_KEY_FILE"), getenv("CTRLZ_HUB_ARTIFACTS_DIR")
	h.WildcardKeyFile = getenv("CTRLZ_WILDCARD_INTAKE_KEY_FILE")
	h.NTSDir = getenv("CTRLZ_HUB_NTS_DIR")
	h.CatalogDir = orDefault(getenv("CTRLZ_HUB_CATALOG_DIR"), defaultHubCatalogDir)
	h.BlockRootKeyFile = getenv("CTRLZ_BLOCK_ROOT_KEY_FILE")
	for n, v := range map[string]string{"CTRLZ_NODE_CA_KEY_FILE": h.NodeCAKeyFile, "CTRLZ_NODE_CA_PEM_FILE": h.NodeCAPEMFile, "CTRLZ_HUB_TLS_KEY_FILE": h.TLSKeyFile,
		"CTRLZ_ZONE_CA_KEY_FILE": h.ZoneCAKeyFile, "CTRLZ_HUB_PUBLIC_DIR": h.PublicDir, "CTRLZ_BUNDLES_DIR": h.BundlesDir, "CTRLZ_TRUST_DIR": h.TrustDir,
		"CTRLZ_POLICY_KEY_FILE": h.PolicyKeyFile, "CTRLZ_HUB_ARTIFACTS_DIR": h.ArtifactsDir, "CTRLZ_WILDCARD_INTAKE_KEY_FILE": h.WildcardKeyFile} {
		if v == "" {
			return fmt.Errorf("CTRLZ_HUB_HOST is set but %s is not", n)
		}
	}
	if err := loadHubAnalytics(getenv, &h); err != nil {
		return err
	}
	// The pools are fixed by their sizes (5.7): the hub's CTRLZ_DB_MAX_CONNS is their sum, and a different
	// number would be a configuration that does not match the pools it is meant to size.
	if c.DBMaxConns != 0 && c.DBMaxConns != hub.PoolTotal {
		return errors.New("CTRLZ_DB_MAX_CONNS of the hub must be " + strconv.Itoa(hub.PoolTotal) + ", the sum of its pools")
	}
	var err error
	if h.nodeCAKey, err = secret.BytesFromFile(h.NodeCAKeyFile); err != nil {
		return err
	}
	if h.tlsKey, err = secret.BytesFromFile(h.TLSKeyFile); err != nil {
		return err
	}
	if h.zoneCAKey, err = secret.BytesFromFile(h.ZoneCAKeyFile); err != nil {
		return err
	}
	if h.policyKey, err = secret.BytesFromFile(h.PolicyKeyFile); err != nil {
		return err
	}
	// Required, not optional: the admin takes an uploaded wildcard whenever its public half is mounted, and a hub that could
	// not open the key would serve the private CA's leaf for a zone the admin told its tenants needs no reinstall.
	if h.wildcardKey, err = secret.BytesFromFile(h.WildcardKeyFile); err != nil {
		return err
	}
	if h.BlockRootKeyFile != "" {
		if h.blockRootKey, err = secret.BytesFromFile(h.BlockRootKeyFile); err != nil {
			return err
		}
	}
	c.Hub = h
	return nil
}

// InstallConfig is what the admin role needs to print an install command (p4-nodes 3.3, 4.2 step 1): the host
// the nodes call, and the three read-only directories it reads: hub_public (the pin the hub writes), the signed bundles (written
// by the worker) and the trust directory that holds root.json. All four are set or none: a half set would print a command that cannot work.
//
//	CTRLZ_HUB_HOST         the names and addresses of the hub leaf; the first is the install host
//	CTRLZ_HUB_PUBLIC_DIR   the volume hub_tls.spki is read from
//	CTRLZ_BUNDLES_DIR      the signed bundles
//	CTRLZ_TRUST_DIR        root.json, from a directory no container writes: the root is the --root the command carries
type InstallConfig struct {
	Host, PublicDir, BundlesDir, TrustDir string
}

// Enabled says whether the admin can print install commands.
func (i InstallConfig) Enabled() bool { return i.Host != "" }

func loadInstallConfig(getenv Getenv, c *Config) error {
	i := InstallConfig{Host: getenv("CTRLZ_HUB_HOST"), PublicDir: getenv("CTRLZ_HUB_PUBLIC_DIR"), BundlesDir: getenv("CTRLZ_BUNDLES_DIR"), TrustDir: getenv("CTRLZ_TRUST_DIR")}
	for n, v := range map[string]string{"CTRLZ_HUB_HOST": i.Host, "CTRLZ_HUB_PUBLIC_DIR": i.PublicDir, "CTRLZ_BUNDLES_DIR": i.BundlesDir, "CTRLZ_TRUST_DIR": i.TrustDir} {
		if v == "" && (i.Host != "" || i.PublicDir != "" || i.BundlesDir != "" || i.TrustDir != "") {
			return fmt.Errorf("the install command needs CTRLZ_HUB_HOST, CTRLZ_HUB_PUBLIC_DIR, CTRLZ_BUNDLES_DIR and CTRLZ_TRUST_DIR together, and %s is not set", n)
		}
	}
	// The keys and the listen address are the hub's alone; the admin mounts no private key (N8).
	for _, n := range []string{"CTRLZ_HUB_LISTEN", "CTRLZ_NODE_CA_KEY_FILE", "CTRLZ_NODE_CA_PEM_FILE", "CTRLZ_HUB_TLS_KEY_FILE", "CTRLZ_ZONE_CA_KEY_FILE", "CTRLZ_POLICY_KEY_FILE", "CTRLZ_HUB_ARTIFACTS_DIR", "CTRLZ_WILDCARD_INTAKE_KEY_FILE"} {
		if getenv(n) != "" {
			return fmt.Errorf("%s is for the hub only", n)
		}
	}
	c.Install = i
	return nil
}

// newInstaller builds the install command maker of the admin role, or nil when the deployment has no hub host.
// The bundles and the trust directory are read through internal/bundleroot (one os.Root, no link, no FIFO), because the worker writes the
// bundles, and the root comes from the trust directory alone; the pin volume is the hub's own, read through os.DirFS. A production admin refuses the lab test root, as the hub does.
func newInstaller(cfg Config) (*nodeadmin.Installer, error) {
	if !cfg.Install.Enabled() {
		return nil, nil
	}
	ic := nodeadmin.InstallConfig{HubHost: cfg.Install.Host, PanelHost: cfg.PanelHost, Public: os.DirFS(cfg.Install.PublicDir),
		Bundles: bundleroot.New(cfg.Install.BundlesDir), Trust: bundleroot.New(cfg.Install.TrustDir)}
	if cfg.Env == EnvProduction {
		ic.DenyRootKeys = hub.LabRootKeyIDs()
	}
	return nodeadmin.NewInstaller(ic)
}

type hubUnit string

const unitHub hubUnit = "hub_node_port"

func (u hubUnit) Valid() bool { return u == unitHub }

// startHub builds the hub and serves its node port until ctx ends. The returned channel receives the one
// error that stops it (or nil after a clean stop); the function is what the health mux asks about its log (healthMux).
func startHub(ctx context.Context, cfg Config, pools *hub.Pools, log *slog.Logger) (<-chan error, func() string, error) {
	caPEM, err := os.ReadFile(cfg.Hub.NodeCAPEMFile)
	if err != nil {
		return nil, nil, errors.New("hub: cannot read the node CA certificate")
	}
	deps := hub.Deps{
		Stores: pools.Stores(), Now: appclock.Now, Log: log,
		NodeCAKeyPEM: cfg.Hub.nodeCAKey, NodeCAPEM: caPEM, HubKeyPEM: cfg.Hub.tlsKey, ZoneKeyPEM: cfg.Hub.zoneCAKey,
		HubHost: cfg.Hub.Host, PanelHost: httpx.HostName(cfg.PanelHost), AdminHost: httpx.HostName(cfg.AdminHost), PublicDir: cfg.Hub.PublicDir, BundlesDir: cfg.Hub.BundlesDir, TrustDir: cfg.Hub.TrustDir, NTSDir: cfg.Hub.NTSDir,
		PolicyKeyPEM: cfg.Hub.policyKey, WildcardKeyPEM: cfg.Hub.wildcardKey, BlockRootKey: cfg.Hub.blockRootKey, ArtifactsDir: cfg.Hub.ArtifactsDir, CatalogDir: cfg.Hub.CatalogDir,
	}
	if cfg.Env == EnvProduction {
		deps.DenyRootKeys = hub.LabRootKeyIDs()
	}
	if cfg.Hub.Analytics() {
		// ClickHouse is not dialled here: the first statement does it, so a ClickHouse that is down stops no login, failover or revocation.
		ch, err := hubingest.OpenCH(cfg.Hub.CHAddr, cfg.Hub.CHUser, cfg.Hub.chPassword.Reveal())
		if err != nil {
			return nil, nil, errors.New("hub: cannot set up the ClickHouse client")
		}
		deps.Ingest = &hub.IngestDeps{
			Dir: cfg.Hub.SpoolDir, SpoolKeyPEM: cfg.Hub.spoolKey, SpoolKeyPrevPEM: cfg.Hub.spoolKeyPrev, Sink: ch,
			LogsQuota: cfg.Hub.WALLogsMax, CountersQuota: cfg.Hub.WALCountersMax,
		}
	}
	h, err := hub.Build(ctx, deps)
	if err != nil {
		return nil, nil, fmt.Errorf("hub: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.Hub.Listen)
	if err != nil {
		return nil, nil, fmt.Errorf("hub: listen: %w", err)
	}
	log.Info("node port started", logattr.Addr("listen", listenAddr(ln)))
	errc := make(chan error, 1)
	safego.Go(log, unitHub, func() {
		var err error
		if safego.Run(log, unitHub, func() { err = h.Serve(ctx, ln) }) {
			err = errors.New("hub: the node port stopped by a panic")
		}
		errc <- err
	})
	return errc, h.LogState, nil
}

// loadHubAnalytics reads the variables of the analytics ingest. CTRLZ_CH_ADDR, CTRLZ_CH_USER and CTRLZ_CH_PASSWORD_FILE are shared with the
// other roles that talk to ClickHouse (the one-shot migrator reads the same three), so they are not on the hub-only list above; this
// function reads them only when the ingest is on. Nothing here is read when CTRLZ_HUB_SPOOL_DIR is unset, and any other variable of the
// block then is a configuration that does not match what it says.
func loadHubAnalytics(getenv Getenv, h *HubConfig) error {
	h.SpoolDir = getenv("CTRLZ_HUB_SPOOL_DIR")
	if h.SpoolDir == "" {
		for _, n := range []string{"CTRLZ_SPOOL_KEY_FILE", "CTRLZ_SPOOL_KEY_PREV_FILE", "CTRLZ_HUB_WAL_LOGS_MAX", "CTRLZ_HUB_WAL_COUNTERS_MAX"} {
			if getenv(n) != "" {
				return fmt.Errorf("%s is set but CTRLZ_HUB_SPOOL_DIR is not", n)
			}
		}
		return nil
	}
	h.SpoolKeyFile, h.SpoolKeyPrevFile = getenv("CTRLZ_SPOOL_KEY_FILE"), getenv("CTRLZ_SPOOL_KEY_PREV_FILE")
	h.CHAddr, h.CHUser, h.CHPasswordFile = getenv("CTRLZ_CH_ADDR"), orDefault(getenv("CTRLZ_CH_USER"), "ctrlz_ingest"), getenv("CTRLZ_CH_PASSWORD_FILE")
	for n, v := range map[string]string{"CTRLZ_SPOOL_KEY_FILE": h.SpoolKeyFile, "CTRLZ_SPOOL_KEY_PREV_FILE": h.SpoolKeyPrevFile,
		"CTRLZ_CH_ADDR": h.CHAddr, "CTRLZ_CH_PASSWORD_FILE": h.CHPasswordFile} {
		if v == "" {
			return fmt.Errorf("CTRLZ_HUB_SPOOL_DIR is set but %s is not", n)
		}
	}
	for n, dst := range map[string]*int64{"CTRLZ_HUB_WAL_LOGS_MAX": &h.WALLogsMax, "CTRLZ_HUB_WAL_COUNTERS_MAX": &h.WALCountersMax} {
		if s := getenv(n); s != "" {
			v, err := strconv.ParseInt(s, 10, 64)
			if err != nil || v < 1<<20 {
				return fmt.Errorf("%s must be a number of bytes, at least 1 MiB", n)
			}
			*dst = v
		}
	}
	var err error
	if h.spoolKey, err = secret.BytesFromFile(h.SpoolKeyFile); err != nil {
		return err
	}
	if h.spoolKeyPrev, err = secret.BytesFromFile(h.SpoolKeyPrevFile); err != nil {
		return err
	}
	if h.chPassword, err = secret.FromFile(h.CHPasswordFile); err != nil {
		return err
	}
	return nil
}

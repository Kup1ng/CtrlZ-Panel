// Package app is the shared start-up of the five Panel roles: api, admin,
// worker, hub and migrate. In P0 each role is a stub that starts, checks its
// database role, serves /healthz and /readyz, and stops cleanly. Real work
// arrives phase by phase and changes only the role's own file.
package app

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/password"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Role is one of the roles the ctrlz binary can run as.
type Role string

// The roles. Each maps to one database role (spec section 2).
const (
	RoleAPI     Role = "api"
	RoleAdmin   Role = "admin"
	RoleWorker  Role = "worker"
	RoleHub     Role = "hub"
	RoleMigrate Role = "migrate"
)

// Roles lists every role, in the order help text shows them.
func Roles() []Role { return []Role{RoleAPI, RoleAdmin, RoleWorker, RoleHub, RoleMigrate} }

// ParseRole accepts a role name.
func ParseRole(s string) (Role, error) {
	for _, r := range Roles() {
		if string(r) == s {
			return r, nil
		}
	}
	return "", fmt.Errorf("unknown role %q", s)
}

// dbRole is the Postgres role this process logs in as.
func (r Role) dbRole() dbRoleName {
	switch r {
	case RoleAPI:
		return "ctrlz_tenant"
	case RoleAdmin:
		return "ctrlz_admin"
	case RoleWorker:
		return "ctrlz_worker"
	case RoleHub:
		return "ctrlz_hub"
	case RoleMigrate:
		return "ctrlz_migrator"
	}
	return ""
}

// dbRoleName is a Postgres login role as a closed string, so a log line may carry it.
type dbRoleName string

// Valid reports membership: the roles a process may log in as.
func (d dbRoleName) Valid() bool {
	switch d {
	case "ctrlz_tenant", "ctrlz_admin", "ctrlz_worker", "ctrlz_hub", "ctrlz_migrator", "ctrlz_compiler":
		return true
	}
	return false
}

// defaultListen is the health and (later) API address of each role.
func (r Role) defaultListen() string {
	switch r {
	case RoleAPI:
		return ":8080"
	case RoleAdmin:
		return ":8081"
	// The hub and the worker serve only the health mux in P1, so their default is loopback
	// (requireLoopbackIfHealthOnly); the hub's node listener is a separate one in P4.
	case RoleHub:
		return "127.0.0.1:8082"
	case RoleWorker:
		return "127.0.0.1:8083"
	}
	return ""
}

// Config is the environment of one process. Secrets are read from files, the
// way Docker secrets arrive, and held as secret.String from the first moment.
type Config struct {
	Role   Role
	Listen string

	// DBHost empty means no database: the stub still starts, and /readyz says
	// so. Compose always sets it.
	DBHost     string
	DBPort     uint16
	DBName     string
	DBSSLMode  string
	DBPassword secret.String
	DBMaxConns int32

	// codeCheck is the start check of schema_compat (schemacompat.go). Run sets it with its logger so a lazy pool logs a refusal once; a
	// Config that never went through Run (a console tool) gets a check that logs nothing, so every pool of every role carries one.
	codeCheck func(ctx context.Context, minCode int64, present bool) error

	// CompilerPassword is the worker's second pool, as ctrlz_compiler (spec
	// section 13, item 1). Empty means the compiler job is not enabled.
	CompilerPassword secret.String

	// ArtifactsDir is the directory of the content-addressed artifact store the compiler writes (P4 6.5), the `artifacts`
	// volume under Compose. Worker only; the compiler job needs it and the compiler pool both.
	ArtifactsDir string

	// CHPreviewPassword is the secret of the ClickHouse user ctrlz_preview (P5 3.4, 9): the worker's filter mode preview reads the raw log
	// through the one analytics reader, at CHAddr. Worker only; the preview and CHAddr come together or not at all, and none leaves the
	// previews to the sweep, which ends them as interrupted. The user is not configurable: the janitor (CHUser) has a secret of its own.
	CHPreviewPassword secret.String

	// DDNSResolver is the DoT or DoH server of the DDNS job (P4 8), a tls:// or https:// URL; empty uses the worker's pinned resolvers (CTRLZ_WORKER_DNS1 to 3).
	// Worker only. It is parsed strictly where it is used (internal/worker/periodic).
	DDNSResolver string

	// BundlesDir, InboxDir and TrustDir are the host directories of p6-ops 3.3 (/srv/ctrlz/bundles, /srv/ctrlz/inbox, /etc/ctrlz/trust), and
	// CatalogKeyFile and EgressProxyFile the two secret files the update engine reads. ReleaseMirror is CTRLZ_RELEASE_MIRROR. Worker only.
	// The update engine (internal/updates) runs when BundlesDir is set; then InboxDir and TrustDir must be too (a half configuration stops
	// the process, as the compiler's does), and the two files are optional (no catalog_key means no geoip or dnsroot is published, and
	// no egress_proxy means a direct client).
	BundlesDir, InboxDir, TrustDir, CatalogKeyFile, EgressProxyFile, ReleaseMirror string
	// ACMEKeyFile is CTRLZ_ACME_KEY_FILE, the private half of acme_key (p6-ops 3.3, 5.10 item 4). With it the worker runs the certificate issuer, which also needs the
	// two intake public keys (Intake); without it there is no issuer. Worker only: the file opens the account keys of every CA. EgressProxyFile is the issuer's proxy too.
	ACMEKeyFile string
	// CatalogDir is CTRLZ_CATALOG_DIR, the tree of p6-catalog 3.3 (raw/ and tables/) that the catalogue importer writes; empty means the worker has no catalogue importer,
	// so the filters and services classes stage their files and say no_importer. CatalogBaseDir is CTRLZ_CATALOG_BASE_DIR, optional: a directory of the base files
	// the first release is made from when no base was ever accepted (D100); a services bundle brings the base otherwise. Worker only.
	CatalogDir, CatalogBaseDir string

	// Env is production (the default), dev or test. Only test may run without
	// key files (see keyring wiring in runtime.go); anything else is a start
	// error, so a typo cannot loosen a deployment.
	Env Env

	// KEKDir holds kek_<domain> key files, /run/secrets under Compose (spec 8,
	// 17.2). The variable is named KEK on purpose: the compose test treats any
	// variable matching KEY as a secret file, and this one is a directory.
	KEKDir string

	// PanelHost and AdminHost are the hostnames the two services answer to, the
	// same variables Caddy reads (spec 2.3 step 6). The panel host can later be
	// overridden by domain_settings.panel_host.
	PanelHost string
	AdminHost string
	// D82AckTenants is the tenants D82 may end Plain DNS for, migrate only (D82_ACK_TENANTS in the deploy settings).
	D82AckTenants string
	// ClaimHost is the name of the claim link, api only (D82, P3 7.5). Empty: the service has no claim link.
	ClaimHost string

	// ValkeyAddr is host:port of the rate limit store; empty means none. Its
	// password is read from a file like the other secrets. Valkey is optional at
	// start: the limiter falls back to an in-process bucket (spec 14.1).
	ValkeyAddr     string
	ValkeyUsername string // the ACL user; empty means the default user
	ValkeyPassword secret.String

	// TrustedProxies are the peers allowed to set X-Forwarded-For on api and admin
	// (CTRLZ_TRUSTED_PROXY): Caddy's fixed address on the app network. Any other
	// container that can reach the port could otherwise write the header itself and
	// pick its own address for every per-network limit (review round 3, admin-r3-13).
	TrustedProxies []netip.Prefix

	// SpoolDir is the api's spool directory for the heavy operations (CTRLZ_SPOOL_DIR, spec 6.5): a disk volume, never a
	// tmpfs, whose pages would count as the container's memory. It is required outside the test environment, emptied at start
	// and must be writable.
	SpoolDir string

	// GeoIPDir is /srv/ctrlz/geoip (CTRLZ_GEOIP_DIR), the files the worker writes (read-write there) and the api and the admin read (read-only there) (p6-catalog 10.3): the api for the
	// city and ISP of an address and the names of networks, the admin for the lookup box and the file sizes of the GeoIP tab. Empty means no GeoIP.
	// A directory that is set but has no files yet is not an error: the reader keeps looking, because the first import comes after the first start.
	GeoIPDir string

	// CHAddr, CHUser and CHPassword say how the process reaches ClickHouse (CTRLZ_CH_ADDR, CTRLZ_CH_USER, CTRLZ_CH_PASSWORD_FILE). The api
	// reads as the user ctrlz_api (p5-analytics 6.1): with no address it has no statistics, every analytics statement is analytics_unavailable
	// and nothing else changes (3.4). The worker is the janitor, ctrlz_janitor (7.3): all three empty leaves the nightly removal off, which is
	// how a deployment without analytics runs, and the account job of 7.4 runs either way since it touches Postgres only. The two roles
	// never share a process. The password is read from its file and never printed.
	CHAddr     string
	CHUser     string
	CHPassword secret.String
	// Profile is the Compose profile (CTRLZ_PROFILE): the analytics admission point takes the numbers of 6.2 for it
	// (admission.AnalyticsForProfile), so the api asks of ClickHouse no more than the profile's limits hold.
	Profile string

	// NoopSMSFile is where the noop SMS gateway appends messages. dev and test
	// only: it exists so a flow test can read an OTP, and a deployment that set
	// it would write codes to disk.
	NoopSMSFile string

	// Argon2 is read for api and admin, the roles that hash passwords (4.1).
	Argon2 password.Settings

	// Hub is the node port of the hub role; it is off (zero) for every other role and for a hub with no
	// CTRLZ_HUB_HOST.
	Hub HubConfig

	// Install is the admin's view of the hub: the host and the two read-only volumes the install command is made
	// from. Zero for every other role.
	Install InstallConfig

	// Ops is the admin's view of the inbox and the public half of acme_key (p6-ops 10.1). Zero for every other role.
	Ops OpsConfig

	// Intake is the admin's view of the two intake public keys an uploaded certificate key is sealed to. Zero for every other role.
	Intake IntakeConfig

	ShutdownTimeout time.Duration
}

// SpoolDirProblem is the refusal of an api that has no spool directory outside the test environment (spec 6.5 property 11). It
// is asked where the api is built and not in LoadConfig, so that the other refusals of a start (the keys, the hashing
// settings) are the ones a person sees first.
func (c Config) SpoolDirProblem() error {
	if c.Role == RoleAPI && c.SpoolDir == "" && c.Env != EnvTest {
		return errors.New("CTRLZ_SPOOL_DIR is required for the api outside the test environment")
	}
	return nil
}

// Getenv is os.Getenv, replaceable in tests.
type Getenv func(string) string

// LoadConfig reads the environment. Variable names:
//
//	CTRLZ_LISTEN                   listen address
//	CTRLZ_DB_HOST, _PORT, _NAME    database address
//	CTRLZ_DB_SSLMODE               disable (default) or require
//	CTRLZ_DB_PASSWORD_FILE         file holding this role's password
//	CTRLZ_DB_COMPILER_PASSWORD_FILE  worker only: the compiler role's password
//	CTRLZ_ARTIFACTS_DIR              worker only: the directory of the artifact store the compiler writes
//	CTRLZ_DDNS_RESOLVER              worker only: tls://host or https://host/path, the resolver of the DDNS job (default: the worker's pinned resolvers (CTRLZ_WORKER_DNS1 to 3))
//	CTRLZ_CLAIM_HOST               api only: the name of the claim link (D82, P3 7.5), an A record with no AAAA
//	CTRLZ_DB_MAX_CONNS             pool size
//	CTRLZ_ENV                      production (default), dev or test
//	CTRLZ_KEK_DIR                  directory of kek_<domain> key files (spec 8)
//	CTRLZ_ARGON2_M_KIB, _T, _CONCURRENCY, _BUDGET_MIB   password hashing cost (spec 4.1)
//	CTRLZ_PANEL_HOST, CTRLZ_ADMIN_HOST     the hostnames of the api and admin services
//	CTRLZ_VALKEY_ADDR, _PASSWORD_FILE      rate limit store (optional)
//	CTRLZ_TRUSTED_PROXY            api and admin: addresses or prefixes allowed to set X-Forwarded-For (required in production)
//	CTRLZ_SPOOL_DIR                api: the spool directory of the heavy operations (required outside test)
//	CTRLZ_GEOIP_DIR                api and admin: the directory of the GeoIP files the worker writes, read-only; worker: the same directory, read-write, which with CTRLZ_CATALOG_DIR registers the geoip importer (optional)
//	CTRLZ_NOOP_SMS_FILE                    dev and test only
func LoadConfig(role Role, getenv Getenv) (Config, error) {
	c := Config{
		Role:            role,
		Listen:          orDefault(getenv("CTRLZ_LISTEN"), role.defaultListen()),
		DBHost:          getenv("CTRLZ_DB_HOST"),
		DBName:          orDefault(getenv("CTRLZ_DB_NAME"), "ctrlz"),
		DBSSLMode:       orDefault(getenv("CTRLZ_DB_SSLMODE"), "disable"),
		ShutdownTimeout: 15 * time.Second,
	}
	var err error
	if c.Env, err = parseEnv(getenv("CTRLZ_ENV")); err != nil {
		return Config{}, err
	}
	c.KEKDir = getenv("CTRLZ_KEK_DIR")
	// The defaults are the ones Compose passes, so a bare local run answers to the
	// same names Caddy serves.
	c.PanelHost = orDefault(getenv("CTRLZ_PANEL_HOST"), "panel.localhost")
	c.AdminHost = orDefault(getenv("CTRLZ_ADMIN_HOST"), "admin.localhost")
	c.ValkeyAddr = getenv("CTRLZ_VALKEY_ADDR")
	c.ValkeyUsername = getenv("CTRLZ_VALKEY_USER")
	if c.TrustedProxies, err = httpx.ParseTrustedProxies(getenv("CTRLZ_TRUSTED_PROXY")); err != nil {
		return Config{}, errors.New("CTRLZ_TRUSTED_PROXY is not a list of addresses or prefixes")
	}
	if f := getenv("CTRLZ_VALKEY_PASSWORD_FILE"); f != "" {
		pw, err := secret.FromFile(f)
		if err != nil {
			return Config{}, err
		}
		c.ValkeyPassword = pw
	}
	if role == RoleAPI {
		c.SpoolDir = getenv("CTRLZ_SPOOL_DIR")
		c.GeoIPDir = getenv("CTRLZ_GEOIP_DIR")
		c.CHAddr = getenv("CTRLZ_CH_ADDR")
		c.CHUser = orDefault(getenv("CTRLZ_CH_USER"), "ctrlz_api")
		c.Profile = getenv("CTRLZ_PROFILE")
		if c.CHAddr != "" {
			f := getenv("CTRLZ_CH_PASSWORD_FILE")
			if f == "" {
				return Config{}, errors.New("CTRLZ_CH_ADDR is set but CTRLZ_CH_PASSWORD_FILE is not")
			}
			pw, err := secret.FromFile(f)
			if err != nil {
				return Config{}, err
			}
			c.CHPassword = pw
		}
	}
	if role == RoleAPI || role == RoleAdmin {
		c.GeoIPDir = getenv("CTRLZ_GEOIP_DIR")
	}
	if f := getenv("CTRLZ_NOOP_SMS_FILE"); f != "" {
		if c.Env == EnvProduction {
			return Config{}, errors.New("CTRLZ_NOOP_SMS_FILE is for dev and test only")
		}
		c.NoopSMSFile = f
	}
	if role.hashesPasswords() {
		if c.Argon2, err = password.FromEnv(getenv); err != nil {
			return Config{}, err
		}
	}
	port, err := strconv.ParseUint(orDefault(getenv("CTRLZ_DB_PORT"), "5432"), 10, 16)
	if err != nil {
		return Config{}, errors.New("CTRLZ_DB_PORT is not a port number")
	}
	c.DBPort = uint16(port)
	if v := getenv("CTRLZ_DB_MAX_CONNS"); v != "" {
		n, err := strconv.ParseInt(v, 10, 32)
		if err != nil || n < 1 {
			return Config{}, errors.New("CTRLZ_DB_MAX_CONNS is not a positive number")
		}
		c.DBMaxConns = int32(n)
	}
	if f := getenv("CTRLZ_DB_PASSWORD_FILE"); f != "" {
		pw, err := secret.FromFile(f)
		if err != nil {
			return Config{}, err
		}
		c.DBPassword = pw
	}
	if f := getenv("CTRLZ_DB_COMPILER_PASSWORD_FILE"); f != "" {
		if role != RoleWorker {
			return Config{}, errors.New("CTRLZ_DB_COMPILER_PASSWORD_FILE is for the worker only")
		}
		pw, err := secret.FromFile(f)
		if err != nil {
			return Config{}, err
		}
		c.CompilerPassword = pw
	}
	if d := getenv("CTRLZ_ARTIFACTS_DIR"); d != "" {
		if role != RoleWorker {
			return Config{}, errors.New("CTRLZ_ARTIFACTS_DIR is for the worker only")
		}
		c.ArtifactsDir = d
	}
	if f := getenv("CTRLZ_ACME_KEY_FILE"); f != "" {
		if role != RoleWorker {
			return Config{}, errors.New("CTRLZ_ACME_KEY_FILE is for the worker only")
		}
		c.ACMEKeyFile = f
	}
	if f := getenv("CTRLZ_CH_PREVIEW_PASSWORD_FILE"); f != "" {
		if role != RoleWorker {
			return Config{}, errors.New("CTRLZ_CH_PREVIEW_PASSWORD_FILE is for the worker only")
		}
		pw, err := secret.FromFile(f)
		if err != nil {
			return Config{}, err
		}
		c.CHPreviewPassword = pw
	}
	if d := getenv("CTRLZ_DDNS_RESOLVER"); d != "" {
		if role != RoleWorker {
			return Config{}, errors.New("CTRLZ_DDNS_RESOLVER is for the worker only")
		}
		c.DDNSResolver = d
	}
	if role == RoleWorker {
		// The directories and files of the update engine (p6-ops 3.3). The hub and the admin read their own copies of the first three
		// (hub.go), so another role neither reads nor refuses them here.
		c.BundlesDir, c.InboxDir, c.TrustDir = getenv("CTRLZ_BUNDLES_DIR"), getenv("CTRLZ_INBOX_DIR"), getenv("CTRLZ_TRUST_DIR")
		c.CatalogKeyFile, c.EgressProxyFile, c.ReleaseMirror = getenv("CTRLZ_CATALOG_KEY_FILE"), getenv("CTRLZ_EGRESS_PROXY_FILE"), getenv("CTRLZ_RELEASE_MIRROR")
		c.CatalogDir, c.CatalogBaseDir = getenv("CTRLZ_CATALOG_DIR"), getenv("CTRLZ_CATALOG_BASE_DIR")
		// The GeoIP directory is the worker's to write (p6-catalog 10.1): the geoip importer is registered only when it is set, next to the catalogue directory.
		c.GeoIPDir = getenv("CTRLZ_GEOIP_DIR")
	}
	if a := getenv("CTRLZ_CH_ADDR"); a != "" && role == RoleWorker {
		f := getenv("CTRLZ_CH_PASSWORD_FILE")
		if f == "" {
			return Config{}, errors.New("CTRLZ_CH_ADDR is set but CTRLZ_CH_PASSWORD_FILE is not")
		}
		pw, err := secret.FromFile(f)
		if err != nil {
			return Config{}, err
		}
		c.CHAddr, c.CHUser, c.CHPassword = a, orDefault(getenv("CTRLZ_CH_USER"), "ctrlz_janitor"), pw
	}
	if t := getenv("CTRLZ_D82_ACK_TENANTS"); t != "" {
		if role != RoleMigrate {
			return Config{}, errors.New("CTRLZ_D82_ACK_TENANTS is for the migrator only")
		}
		c.D82AckTenants = t
	}
	if h := getenv("CTRLZ_CLAIM_HOST"); h != "" {
		if role != RoleAPI {
			return Config{}, errors.New("CTRLZ_CLAIM_HOST is for the api only")
		}
		c.ClaimHost = h
	}
	if c.DBHost != "" && c.DBPassword.IsZero() {
		return Config{}, errors.New("CTRLZ_DB_HOST is set but CTRLZ_DB_PASSWORD_FILE is not")
	}
	if role == RoleMigrate && c.DBHost == "" {
		return Config{}, errors.New("migrate needs CTRLZ_DB_HOST")
	}
	if err := loadIntakeConfig(role, getenv, &c); err != nil {
		return Config{}, err
	}
	if err := loadOpsConfig(role, getenv, &c); err != nil {
		return Config{}, err
	}
	if err := loadHubConfig(role, getenv, &c); err != nil {
		return Config{}, err
	}
	if c.Hub.Enabled() && c.DBHost == "" {
		return Config{}, errors.New("the hub node port needs CTRLZ_DB_HOST")
	}
	return c, nil
}

func orDefault(v, d string) string {
	if v == "" {
		return d
	}
	return v
}

// storeConfig builds the store configuration for a service role.
func (c Config) storeConfig(dbRole store.Role, pw secret.String) store.Config {
	check := c.codeCheck
	if check == nil {
		check = codeCheck(nil)
	}
	return store.Config{
		Host:            c.DBHost,
		Port:            c.DBPort,
		Database:        c.DBName,
		Role:            dbRole,
		Password:        pw,
		SSLMode:         c.DBSSLMode,
		MaxConns:        c.DBMaxConns,
		ConnectTimeout:  10 * time.Second,
		MaxConnLifetime: time.Hour,
		ApplicationName: "ctrlz-" + string(c.Role),
		CodeCheck:       check,
	}
}

// Env is the deployment kind, CTRLZ_ENV.
type Env string

// The environments of spec 17.2.
const (
	EnvProduction Env = "production"
	EnvDev        Env = "dev"
	EnvTest       Env = "test"
)

func parseEnv(s string) (Env, error) {
	switch Env(s) {
	case "":
		// Unset means production: a deployment that forgot the variable must get
		// the strict behaviour, not the lenient one.
		return EnvProduction, nil
	case EnvProduction, EnvDev, EnvTest:
		return Env(s), nil
	}
	return "", errors.New("CTRLZ_ENV must be production, dev or test")
}

// KeyDomains are the key domains this role holds (spec 2.1). The split is the
// point of the design: a compromised api cannot read SMS credentials, and a
// compromised worker cannot read TOTP seeds. hub and migrate hold none.
//
// The api holds doh_token from P3 (AUTH 8.1, P3 11.5): it seals the DoH token of every new Endpoint and opens it for every
// resolver view, so a deployment without that key file must fail at start and not answer 500 at the first Endpoint.
func (r Role) KeyDomains() []string {
	switch r {
	case RoleAPI:
		return []string{keyring.DomainUserTOTP, keyring.DomainOTPDelivery, keyring.DomainAuthMAC, keyring.DomainDOHToken}
	case RoleAdmin:
		return []string{keyring.DomainAdminTOTP, keyring.DomainSMSCred, keyring.DomainAdminMAC, keyring.DomainInviteSign}
	case RoleWorker:
		return []string{keyring.DomainSMSCred, keyring.DomainOTPDelivery}
	}
	return nil
}

// PublicDomains are the signing domains whose public half this role holds (spec 8.3, D67). The api opens
// invite links and can never make one: it gets pub_invite_sign, which is no secret, and not the key.
func (r Role) PublicDomains() []string {
	if r == RoleAPI {
		return []string{keyring.DomainInviteSign}
	}
	return nil
}

// hashesPasswords is true for the roles that run Argon2 (4.1).
func (r Role) hashesPasswords() bool { return r == RoleAPI || r == RoleAdmin }

// Valid reports whether r is one of the roles, so a log line may carry it.
func (r Role) Valid() bool {
	for _, k := range Roles() {
		if r == k {
			return true
		}
	}
	return false
}

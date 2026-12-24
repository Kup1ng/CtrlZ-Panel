package hostops

// What the conversion carries from the old tree to the release layout (p7-panel-convert 4.2): the secrets and the .env. `check` judges
// both in place and copies neither: a second set of keys must not lie on the host before the window.

import (
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// AdoptSecretNames are the files of the secrets directory: what scripts/gen-secrets.sh makes (kek_root and the files `keys derive` makes
// from it included) and the two leftovers. TestAdoptSecretNames holds the list to the script and to the `secrets:` of the Compose file.
// A name that is missing is refused, because the script would quietly make a new node CA, hub key or database password in its place.
func AdoptSecretNames() []string {
	return append([]string{
		"pg_superuser_password", "pg_migrator_password", "pg_tenant_password", "pg_hub_password", "pg_compiler_password", "pg_worker_password",
		"pg_keytool_password", "pg_admin_password", "pg_domain_apply_password",
		"clickhouse_migrator_password", "clickhouse_ingest_password", "clickhouse_api_password", "clickhouse_preview_password",
		"clickhouse_janitor_password", "clickhouse_backup_password",
		"valkey_password_api", "valkey_password_admin",
		"policy_key", "policy_key_pub", "node_ca_key", "node_ca_pem", "hub_tls_key", "zone_ca_key", "block_root_key",
		"wildcard_intake_key", "wildcard_intake_pub", "web_intake_key", "web_intake_pub", "spool_key", "spool_key_prev",
		"acme_key", "acme_key_pub", "catalog_key", "catalog_key_pub", "egress_proxy",
		"kek_root", "kek_user_totp", "kek_otp_delivery", "kek_auth_mac", "kek_admin_totp", "kek_sms_cred", "kek_doh_token", "kek_admin_mac",
		"kek_cert_wrap", "kek_invite_sign", "pub_invite_sign",
	}, AdoptLeftoverSecrets()...)
}

// AdoptLeftoverSecrets are files of earlier layouts that the server holds and the generator no longer knows. They are carried as they
// are, and one that is missing is no refusal.
func AdoptLeftoverSecrets() []string { return []string{"clickhouse_password", "proof_key"} }

// secrets judges the names, the files, the two pins and the target of the copy.
func (c *adoptRun) secrets() {
	dir := filepath.Join(c.p.Opt, "secrets")
	entries, err := os.ReadDir(dir)
	if err != nil {
		c.r.refuse(AdoptSecretMissing, dir+" does not read")
		return
	}
	have := map[string]bool{}
	for _, e := range entries {
		name := e.Name()
		have[name] = true
		st, err := os.Lstat(filepath.Join(dir, name))
		switch {
		case err != nil || !st.Mode().IsRegular():
			c.r.refuse(AdoptSecretFile, name+" is not a plain file")
		case st.Size() > adoptSecretCap:
			// The copy of the window reads it under this limit.
			c.r.refuse(AdoptSecretFile, fmt.Sprintf("%s is over %d MiB, so it is no secret", name, adoptSecretCap>>20))
		case st.Size() == 0 && name != "egress_proxy" && name != "spool_key_prev":
			c.r.refuse(AdoptSecretEmpty, name+" is empty")
		case !slices.Contains(AdoptSecretNames(), name):
			c.r.note("secrets: " + name + " is in no list of this tool and is carried as it is")
		}
	}
	for _, name := range AdoptSecretNames() {
		switch {
		case have[name]:
		case slices.Contains(AdoptLeftoverSecrets(), name):
			c.r.note("secrets: the leftover " + name + " is not there")
		case name == "kek_root":
			c.r.note("secrets: kek_root is not on this host, as the product advises")
		case name == "clickhouse_backup_password":
			c.r.note("secrets: clickhouse_backup_password is new and is made in the window")
		default:
			c.r.refuse(AdoptSecretMissing, name+" is missing")
		}
	}
	if have["kek_root"] {
		c.r.note("secrets: kek_root is on this host and is carried. Keep a copy off the server and then delete it here: it opens every backup")
	}
	if left, err := os.ReadDir(c.p.Secrets); err == nil && len(left) > 0 {
		c.r.refuse(AdoptSecretsTarget, c.p.Secrets+" is not empty")
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		c.r.refuse(AdoptSecretsTarget, c.p.Secrets+" does not read")
	}
	c.hubPin(dir)
	c.nodeCA(dir)
}

// hubPin compares the key in the secrets with the pin the running hub published. Every node holds that pin: a key that is not the one in
// use would cut all of them off at the first start of the new hub.
func (c *adoptRun) hubPin(dir string) {
	b, err := trust.ReadKeyFile(filepath.Join(dir, "hub_tls_key"))
	if err != nil {
		c.r.refuse(AdoptHubPin, "hub_tls_key does not read")
		return
	}
	key, err := hubpki.ParseKey(b)
	if err != nil {
		c.r.refuse(AdoptHubPin, "hub_tls_key is not a private key")
		return
	}
	pin, err := hubpki.SPKISHA256(&key.PublicKey)
	if err != nil {
		c.r.refuse(AdoptHubPin, "hub_tls_key has no pin")
		return
	}
	live, err := c.script("hub-pin")
	if err != nil || strings.TrimSpace(live) != base64.StdEncoding.EncodeToString(pin) {
		c.r.refuse(AdoptHubPin, "the pin of hub_tls_key is not the one the running hub published")
	}
}

func (c *adoptRun) nodeCA(dir string) {
	key, kerr := trust.ReadKeyFile(filepath.Join(dir, "node_ca_key"))
	cert, cerr := trust.ReadKeyFile(filepath.Join(dir, "node_ca_pem"))
	if kerr != nil || cerr != nil {
		c.r.refuse(AdoptNodeCA, "node_ca_key or node_ca_pem does not read")
		return
	}
	if _, err := hubpki.LoadNodeCA(key, cert, c.env.Now()); err != nil {
		c.r.refuse(AdoptNodeCA, "node_ca_pem is not the CA certificate of node_ca_key")
	}
}

// adoptResolvers are the three resolver values the worker's container gets today, or none when they were not read.
type adoptResolvers struct{ v []netip.Addr }

// list is the resolver lines of firewall.conf from which WorkerDNSLines writes the same three values again: a second or third value that
// only repeats the first is left to it.
func (e adoptResolvers) list() []netip.Addr {
	switch {
	case len(e.v) != 3:
		return nil
	case e.v[2] != e.v[0]:
		return e.v
	case e.v[1] != e.v[0]:
		return e.v[:2]
	}
	return e.v[:1]
}

func adoptEnvKey() *regexp.Regexp { return regexp.MustCompile(`^[A-Z][A-Z0-9_]*$`) }

// adoptKnownKeys are the keys compose.env may hold: what the release's Compose files read, what its example and profiles set, the lines
// an install owns, and MEM_CADDY, which the old releases read and this one leaves alone (see the caddy service).
func adoptKnownKeys(files map[string][]byte) map[string]bool {
	known := map[string]bool{"MEM_CADDY": true}
	for _, k := range InstallOwnedEnvKeys() {
		known[k] = true
	}
	interpolated := regexp.MustCompile(`\$\{([A-Z][A-Z0-9_]*)`)
	assigned := regexp.MustCompile(`(?m)^\s*#?\s*([A-Z][A-Z0-9_]*)=`)
	for name, b := range files {
		var re *regexp.Regexp
		switch {
		case strings.HasSuffix(name, ".yml"):
			re = interpolated
		case strings.HasSuffix(name, ".env") || strings.HasSuffix(name, ".env.example"):
			re = assigned
		default:
			continue
		}
		for _, m := range re.FindAllSubmatch(b, -1) {
			known[string(m[1])] = true
		}
	}
	return known
}

// readDotEnv reads an .env of Compose: the value of each key (the last one wins), the keys in the order they first appear and the
// numbers of the lines that are not KEY=value. No value is ever put into an error.
func readDotEnv(path string) (vals map[string]string, keys []string, bad []int, err error) {
	b, err := readCapped(path, 64<<10)
	if err != nil {
		return nil, nil, nil, err
	}
	vals = map[string]string{}
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || !adoptEnvKey().MatchString(k) {
			bad = append(bad, i+1)
			continue
		}
		if _, seen := vals[k]; !seen {
			keys = append(keys, k)
		}
		v = strings.TrimSpace(v)
		if len(v) > 1 && (v[0] == '"' || v[0] == '\'') && v[len(v)-1] == v[0] {
			v = v[1 : len(v)-1]
		}
		vals[k] = v
	}
	return vals, keys, bad, nil
}

// environment judges the old .env: every key is one the release knows, the profile is small (precondition 9), and the three effective
// resolver values are addresses. A value is never printed.
func (c *adoptRun) environment() {
	path := filepath.Join(c.p.Opt, "deploy", "compose", ".env")
	if st, err := os.Lstat(path); err != nil || !st.Mode().IsRegular() {
		c.r.refuse(AdoptEnvUnknown, path+" is not a readable file")
		return
	}
	vals, keys, bad, err := readDotEnv(path)
	if err != nil {
		c.r.refuse(AdoptEnvUnknown, path+" does not read")
		return
	}
	for _, n := range bad {
		c.r.refuse(AdoptEnvUnknown, ".env line "+itoa(n)+" is not KEY=value")
	}
	// Without the release's files the keys can not be judged; the archive's refusal is in the report then.
	if _, ok := c.files["deploy/compose/docker-compose.yml"]; ok {
		known := adoptKnownKeys(c.files)
		for _, k := range keys {
			if !known[k] {
				c.r.refuse(AdoptEnvUnknown, "the key "+k+" of .env is not one the release knows")
			}
		}
	}
	if vals["CTRLZ_PROFILE"] != "small" {
		c.r.refuse(AdoptProfile, "the live .env does not run the profile small")
	}
	first := vals["CTRLZ_WORKER_DNS1"]
	var resolvers []netip.Addr
	for _, key := range []string{"CTRLZ_WORKER_DNS1", "CTRLZ_WORKER_DNS2", "CTRLZ_WORKER_DNS3"} {
		v := vals[key]
		if v == "" {
			v = first // the Compose file's own default
		}
		a, err := netip.ParseAddr(v)
		if err != nil {
			c.r.refuse(AdoptResolverMissing, key+" is not an address, so the resolvers of the worker can not be kept")
			return
		}
		resolvers = append(resolvers, a)
	}
	c.env3 = adoptResolvers{v: resolvers}
}

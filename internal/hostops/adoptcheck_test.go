package hostops

// `adopt check` over the hand-made host of scripts/adoptlab/old-host, filled with documentation addresses, and a runner that answers as
// the live panel did when it was read on 2026-12-23. What a real Docker, ClickHouse or nft answers is not proven here: the read verbs run
// against the old stack at the end of scripts/adoptlab/old-layout.sh on GitHub.

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/adoptscript"
	chmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/clickhouse"
)

// adoptValues fill the placeholders of the fixture: documentation ranges, no address of a real machine.
func adoptValues() *strings.Replacer {
	var pairs []string
	for k, v := range map[string]string{
		"UPLINK_IF": "eth0", "PRIV_IF": "ens7", "ROUTER6_LL": "fe80::1", "ROUTER6_MAC": "02:00:00:00:00:01",
		"NODE1_MAIN4": "198.51.100.101", "NODE2_MAIN4": "198.51.100.103", "NODE1_PROXY4": "198.51.100.102", "NODE2_PROXY4": "198.51.100.104",
		"NODE1_FREE4": "198.51.100.121", "NODE2_FREE4": "198.51.100.122", "NODE1_PRV4": "192.0.2.11", "NODE2_PRV4": "192.0.2.12",
		"PANEL_PRV4": "192.0.2.7", "PRV_NET4": "192.0.2.0/24", "CADDY_BRIDGE4": "192.0.2.2", "PANEL_HOST": "panel.localhost",
		"ADMIN_HOST": "admin.localhost", "HUB_HOST": "localhost", "CLAIM_HOST": "verify.localhost", "WORKER_DNS1": "203.0.113.53",
	} {
		pairs = append(pairs, "%%"+k+"%%", v)
	}
	return strings.NewReplacer(pairs...)
}

func repoText(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("..", "..", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func writeAt(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// ecPEM is a new P-256 key as gen-secrets.sh writes one.
func ecPEM(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return k, string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

func caPEM(t *testing.T, k *ecdsa.PrivateKey) string {
	t.Helper()
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test node CA"},
		NotBefore: installNow.Add(-time.Hour), NotAfter: installNow.AddDate(10, 0, 0), IsCA: true, BasicConstraintsValid: true,
		MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// adoptTool is the content of the host tool in the test release and of the binary that runs the check.
const adoptTool = "the host tool of this release"

// adoptRig is a host the check passes. Each case of TestAdoptCheckRefuses breaks one thing of it.
type adoptRig struct {
	t       *testing.T
	root    string
	env     AdoptCheckEnv
	kit     *installKit
	archive string
	chImage string
	// files are those of the release the archive was built from.
	files map[string]string
	// out is what each verb of host-adopt.sh prints; a verb that is not in it fails.
	out      map[string]string
	packages string
	failed   string // systemctl list-units --failed
	inactive string
	noNet    bool
	nftErr   error
	free     uint64
	// sshd is what `sshd -T` prints; socket the Listen lines of an active ssh.socket, "" when it is not active.
	sshd, socket string
	calls        []string
	loaded       string // what nft was given to check
}

func (h *adoptRig) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return h.RunStdin(ctx, nil, name, args...)
}

func (h *adoptRig) RunStdin(_ context.Context, in io.Reader, name string, args ...string) ([]byte, error) {
	line := name + " " + strings.Join(args, " ")
	if name == "sh" {
		if len(args) != 4 || args[0] != "-c" || args[1] != string(adoptscript.Text()) || args[2] != adoptscript.Name {
			h.t.Errorf("sh ran something other than the embedded script")
			return nil, errors.New("not the script")
		}
		h.calls = append(h.calls, "sh host-adopt "+args[3])
		out, ok := h.out[args[3]]
		if !ok {
			return nil, errors.New("verb failed")
		}
		return []byte(out), nil
	}
	h.calls = append(h.calls, line)
	switch {
	case name == "dpkg-query":
		return []byte(h.packages), nil
	case line == "systemctl list-units --failed --all --plain --no-legend --no-pager":
		return []byte(h.failed), nil
	case line == "systemctl is-active --quiet ssh.socket":
		if h.socket == "" {
			return nil, &ExitError{name, 3}
		}
		return nil, nil
	case line == "systemctl show ssh.socket --property=Listen":
		return []byte(h.socket), nil
	case line == "sshd -T":
		if h.sshd == "" {
			return nil, &ExitError{name, 255}
		}
		return []byte(h.sshd), nil
	case name == "systemctl" && len(args) == 3 && args[0] == "is-active" && args[1] == "--quiet":
		if args[2] == h.inactive {
			return nil, errors.New("inactive")
		}
		return nil, nil
	case line == "ip -j addr show" && !h.noNet:
		return []byte(`[{"ifname":"lo","mtu":65536,"addr_info":[{"local":"127.0.0.1","prefixlen":8,"scope":"host"}]},
{"ifname":"eth0","mtu":1500,"addr_info":[{"local":"203.0.113.7","prefixlen":24,"scope":"global"},{"local":"2001:db8::7","prefixlen":64,"scope":"global"}]},
{"ifname":"ens7","mtu":1450,"addr_info":[{"local":"192.0.2.7","prefixlen":24,"scope":"global"}]},
{"ifname":"docker0","mtu":1500,"addr_info":[{"local":"172.17.0.1","prefixlen":16,"scope":"global"}]}]`), nil
	case line == "ip -j -4 route show table main" && !h.noNet:
		return []byte(`[{"dst":"default","gateway":"203.0.113.1","dev":"eth0","protocol":"static"},{"dst":"203.0.113.0/24","dev":"eth0","protocol":"kernel"}]`), nil
	case line == "ip -j -6 route show table main" && !h.noNet:
		return []byte(`[{"dst":"2001:db8::/64","dev":"eth0","protocol":"ra"},{"dst":"default","gateway":"fe80::1","dev":"eth0","protocol":"ra"}]`), nil
	case line == "nft -c -f -":
		b, err := io.ReadAll(in)
		if err != nil {
			return nil, err
		}
		h.loaded = string(b)
		return nil, h.nftErr
	case name == "ip":
		return nil, errors.New("no network")
	}
	h.t.Errorf("a command that is not a read of the check: %q", line)
	return nil, errors.New("not expected")
}

func newAdoptRig(t *testing.T) *adoptRig {
	t.Helper()
	root := t.TempDir()
	at := func(p ...string) string { return filepath.Join(append([]string{root}, p...)...) }
	h := &adoptRig{t: t, root: root, kit: newInstallKit(t), free: 30 << 30, sshd: "port 22\nlistenaddress 0.0.0.0:22\nlistenaddress [::]:22\n"}
	fill := adoptValues()
	layer := "scripts/adoptlab/old-host/"

	// The archive: the repository's own Compose file, example, profiles and chrony configuration, so the check is held to them.
	compose := repoText(t, "deploy/compose/docker-compose.yml")
	h.chImage = regexp.MustCompile(`clickhouse/clickhouse-server:[^\s@]+@sha256:[0-9a-f]{64}`).FindString(compose)
	h.files = map[string]string{
		"release.json":                         releaseJSON("26.12.1"),
		"host/ctrlz":                           adoptTool,
		"deploy/compose/release.yml":           "services: {}\n",
		"deploy/compose/docker-compose.yml":    compose,
		"deploy/compose/.env.example":          repoText(t, "deploy/compose/.env.example"),
		"deploy/compose/profiles/small.env":    repoText(t, "deploy/compose/profiles/small.env"),
		"deploy/compose/profiles/standard.env": repoText(t, "deploy/compose/profiles/standard.env"),
		"deploy/chrony/panel.conf":             repoText(t, "deploy/chrony/panel.conf"),
		"deploy/host/ctrlz-acme-renew":         repoText(t, "deploy/host/ctrlz-acme-renew"),
		"migrations/postgres/bootstrap/x.sql":  "SELECT 1;\n",
	}
	h.archive = h.kit.panelArchive(t, h.files)

	writeAt(t, at("opt", "deploy", "compose", ".env"), fill.Replace(repoText(t, layer+"compose.env")))
	// The old stack is started from this file by the way back; the checks read the release's own.
	writeAt(t, at("opt", "deploy", "compose", "docker-compose.yml"), "name: ctrlz\n")
	writeAt(t, at("etc", "firewall.nft"), fill.Replace(repoText(t, layer+"firewall.nft")))
	writeAt(t, at("trust", "root.json"), string(h.kit.rootBytes))
	writeAt(t, at("chrony", "chrony.conf"), fill.Replace(repoText(t, layer+"chrony.conf")))
	allows, err := os.ReadDir(filepath.Join("..", "..", filepath.FromSlash(layer), "chrony-nodes.d"))
	if err != nil || len(allows) == 0 {
		t.Fatalf("the allow files of the fixture: %v", err)
	}
	for _, e := range allows {
		writeAt(t, at("chrony", "nodes.d", e.Name()), fill.Replace(repoText(t, layer+"chrony-nodes.d/"+e.Name())))
	}
	writeAt(t, at("proc", "self", "exe"), adoptTool)
	writeAt(t, at("sbin", "ctrlz-acme-renew"), h.files["deploy/host/ctrlz-acme-renew"])
	writeAt(t, at("proc", "net", "tcp"), "  sl  local_address rem_address   st\n   0: 00000000:0016 00000000:0000 0A 00000000:00000000\n")

	// The secrets: every name but the one the release adds, with real keys where the check reads one.
	for _, name := range AdoptSecretNames() {
		if name == "clickhouse_backup_password" {
			continue
		}
		text := strings.Repeat("s", 49)
		if name == "egress_proxy" || name == "spool_key_prev" {
			text = ""
		}
		writeAt(t, at("opt", "secrets", name), text)
	}
	hub, hubPEM := ecPEM(t)
	ca, caKeyPEM := ecPEM(t)
	writeAt(t, at("opt", "secrets", "hub_tls_key"), hubPEM)
	writeAt(t, at("opt", "secrets", "node_ca_key"), caKeyPEM)
	writeAt(t, at("opt", "secrets", "node_ca_pem"), caPEM(t, ca))
	spki, err := x509.MarshalPKIXPublicKey(&hub.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256(spki)

	var stack, volumes strings.Builder
	for _, s := range adoptServices() {
		image := "ctrlz/panel:dev"
		if s == "clickhouse" {
			image = h.chImage
		}
		stack.WriteString(s + "|running|healthy|" + image + "\n")
	}
	stack.WriteString("migrate|exited||ctrlz/panel:dev\n")
	for _, name := range []string{"pgdata", "valkey_api_data", "valkey_admin_data", "caddy_data", "caddy_config", "hub_public", "api_spool",
		"artifacts", "chdata", "hub_spool"} {
		point := at("volumes", "ctrlz_"+name, "_data")
		dir := point
		if name == "pgdata" {
			dir = filepath.Join(point, "18", "docker")
		}
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		volumes.WriteString(name + "|112640|" + point + "\n")
	}

	h.out = map[string]string{
		"stack":   stack.String(),
		"volumes": volumes.String(),
		"db-nodes": "n1|active|5|198.51.100.101||198.51.100.101|198.51.100.121|198.51.100.102|198.51.100.102|node-1\n" +
			"n2|active|7|198.51.100.103||198.51.100.103|198.51.100.122|198.51.100.104|198.51.100.104|node-2\n",
		"db-enrolments": "",
		"db-hold":       "f|f|f\n",
		"db-foreign":    "",
		"ch-access":     "",
		// The version of the live data as it was read: the panel of 09ed8b57 has ClickHouse migrations 1 to 3.
		"ch-version": "3\n",
		// The hub's network has a gateway of each family, and this host's own connections come from both.
		"hub-peers": "gateway 172.22.0.1\ngateway 2001:db8:22::1\n0      0      172.22.0.2:9443 198.51.100.101:38348\n" +
			"0      0      [::ffff:172.22.0.2]:9443 [::ffff:198.51.100.103]:12666\n0      0      172.22.0.2:9443 172.22.0.1:40000\n" +
			"0      0      [2001:db8:22::2]:9443 [2001:db8:22::1]:40002\n",
		// A private address asked hours ago and chrony still lists it: no node uses it now.
		"time-clients": "Hostname                      NTP   Drop Int IntL Last     Cmd   Drop Int  Last\n" +
			"===============================================================================\n" +
			"127.0.0.1                       0      0   -   -     -       5      0   -     1\n" +
			"198.51.100.101                 12      0   6   -    23       0      0   -     -\n" +
			"198.51.100.103                 12      0   6   -   17m       0      0   -     -\n" +
			"192.0.2.200                     3      0   6   -    3h       0      0   -     -\n",
		"hub-pin": base64.StdEncoding.EncodeToString(pin[:]) + "\n",
	}
	var packages strings.Builder
	for _, p := range []string{"docker-ce", "docker-compose-plugin", "chrony", "nftables", "containerd.io"} {
		packages.WriteString(p + " install ok installed\n")
	}
	packages.WriteString("docker.io deinstall ok config-files\n")
	h.packages = packages.String()
	h.failed = "motd-news.service loaded failed failed Message of the Day\n"

	h.env = AdoptCheckEnv{
		Run: h,
		Paths: AdoptHostPaths{Opt: at("opt"), Etc: at("etc"), Trust: at("trust"), Secrets: at("srv", "secrets"), Srv: at("srv"),
			Ops: at("ops"), Proc: at("proc"), ChronyConf: at("chrony", "chrony.conf"), ChronyDir: at("chrony", "nodes.d"),
			DaemonJSON: at("docker", "daemon.json"), RenewScript: at("sbin", "ctrlz-acme-renew")},
		Host: InstallPaths{
			Opt: at("opt"), Etc: at("etc"), Srv: at("srv"), Chrony: at("chrony"), DockerEtc: at("docker"),
			EtcGroup: at("etc-group"), Secrets: at("srv", "secrets"), Trust: at("trust"),
			HostTool: HostPaths{Tool: at("sbin", "ctrlz"), SystemdDir: at("systemd"), FallbackFile: at("lib", "firewall-fallback.nft"),
				StateDir: at("var-host"), OpsDir: at("ops")},
			Firewall:   Paths{StateDir: at("var-host"), NftablesConf: at("etc-nftables.conf")},
			RootSymlnk: at("etc", "root.json"),
		},
		Now:        func() time.Time { return installNow },
		MemKiB:     5925 << 10,
		Disk:       func(string) (uint64, uint64, error) { return h.free, 1 << 40, nil },
		Interfaces: func() ([]string, error) { return []string{"lo", "eth0", "ens7", "docker0", "br-cz-hubin"}, nil },
		SecretsPublic: func(string) (ed25519.PublicKey, ed25519.PublicKey, error) {
			return h.kit.policyPub, h.kit.catPub, nil
		},
	}
	return h
}

func (h *adoptRig) check() *AdoptReport { return AdoptCheck(context.Background(), h.env, h.archive) }

func words(r *AdoptReport) []string {
	var out []string
	for _, x := range r.Refused {
		if !slices.Contains(out, x.Word) {
			out = append(out, x.Word)
		}
	}
	return out
}

// The host as it was read passes: one resolver line, allow lines beyond the node set, no kek_root question to answer, memory below the
// floor of an install. Mutations: comparing the three resolver lines as text and not as effective values refuses it for the absent
// second line; asking the allow lines to equal the set refuses it for the private addresses; counting a gateway (of IPv4 or IPv6) or
// a three hour old time client as a node source refuses it; refusing the reviewed ClickHouse migration above the live version refuses
// it. A new ClickHouse migration fails this test until it is reviewed for adoptCHExpand or the conversion is over.
func TestAdoptCheckPassesTheHostAsItIs(t *testing.T) {
	h := newAdoptRig(t)
	r := h.check()
	if len(r.Refused) != 0 {
		t.Fatalf("refused: %+v", r.Refused)
	}
	if r.Release != "26.12.1" || !r.BelowFloor || r.Adopted {
		t.Errorf("release %q, below floor %v, adopted %v", r.Release, r.BelowFloor, r.Adopted)
	}
	arch, err := os.ReadFile(h.archive)
	if err != nil {
		t.Fatal(err)
	}
	if sum := sha256.Sum256(arch); r.ArchiveSHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("the archive's hash is %q", r.ArchiveSHA256)
	}
	if want := []string{"198.51.100.101", "198.51.100.103"}; !slices.Equal(r.Peers, want) {
		t.Errorf("peers %v, want %v", r.Peers, want)
	}
	for _, line := range []string{"uplink4 eth0 203.0.113.7/24 203.0.113.1", "router6 fe80::1 02:00:00:00:00:01", "static4 ens7 addr 192.0.2.7/24",
		"resolver 203.0.113.53"} {
		if !strings.Contains(r.HostFile, line) {
			t.Errorf("firewall.conf has no line %q:\n%s", line, r.HostFile)
		}
	}
	if strings.Count(r.HostFile, "resolver ") != 1 {
		t.Errorf("one live resolver line must give one resolver:\n%s", r.HostFile)
	}
	notes := strings.Join(r.Notes, "\n")
	for _, want := range []string{"`allow 192.0.2.11` will go", "kek_root is on this host", "motd-news.service", "below the floor",
		"INSERT on bundle_requests is taken from ctrlz_admin (held)", "ClickHouse migration 4 is applied to the live data"} {
		if !strings.Contains(notes, want) {
			t.Errorf("no note %q in:\n%s", want, notes)
		}
	}
	if !strings.Contains(h.loaded, "198.51.100.101") || !strings.Contains(h.loaded, "policy drop") {
		t.Errorf("nft was not given the table with the node sets")
	}
}

// kek_root and the two leftovers may be absent. Mutation: listing kek_root or a leftover as required refuses this.
func TestAdoptCheckWithoutKekRootAndLeftovers(t *testing.T) {
	h := newAdoptRig(t)
	for _, name := range []string{"kek_root", "clickhouse_password", "proof_key"} {
		if err := os.Remove(filepath.Join(h.env.Paths.Opt, "secrets", name)); err != nil {
			t.Fatal(err)
		}
	}
	r := h.check()
	if len(r.Refused) != 0 {
		t.Fatalf("refused: %+v", r.Refused)
	}
	if notes := strings.Join(r.Notes, "\n"); strings.Contains(notes, "kek_root is on this host") || !strings.Contains(notes, "leftover proof_key") {
		t.Errorf("notes:\n%s", notes)
	}
}

func TestAdoptCheckRefuses(t *testing.T) {
	secret := func(h *adoptRig, name string) string { return filepath.Join(h.env.Paths.Opt, "secrets", name) }
	dotEnv := func(h *adoptRig) string { return filepath.Join(h.env.Paths.Opt, "deploy", "compose", ".env") }
	edit := func(t *testing.T, path, old, new string) {
		t.Helper()
		b, err := os.ReadFile(path)
		if err != nil || !bytes.Contains(b, []byte(old)) {
			t.Fatalf("%s does not hold %q (%v)", path, old, err)
		}
		writeAt(t, path, strings.Replace(string(b), old, new, 1))
	}
	remove := func(t *testing.T, path string) {
		t.Helper()
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
	}
	// Each case is one broken thing and names the word it must be refused with; the mutation it catches is dropping that judgement.
	cases := []struct {
		word, name string
		break_     func(t *testing.T, h *adoptRig)
	}{
		{AdoptLeftover, "a volume set aside already", func(t *testing.T, h *adoptRig) {
			writeAt(t, filepath.Join(h.root, "volumes", "ctrlz_caddy_data", "_data.pre-adopt", "x"), "x")
		}},
		{AdoptLeftover, "the database set aside already", func(t *testing.T, h *adoptRig) {
			writeAt(t, filepath.Join(h.root, "volumes", "ctrlz_pgdata", "_data", "18", "docker.pre-adopt", "x"), "x")
		}},
		{AdoptEngineMissing, "no Compose plugin", func(_ *testing.T, h *adoptRig) {
			h.packages = strings.Replace(h.packages, "docker-compose-plugin install ok installed\n", "", 1)
		}},
		{AdoptEngineForeign, "docker.io beside docker-ce", func(_ *testing.T, h *adoptRig) { h.packages += "podman-docker install ok installed\n" }},
		{AdoptDaemonJSON, "a daemon.json of somebody's own", func(t *testing.T, h *adoptRig) { writeAt(t, h.env.Paths.DaemonJSON, `{"iptables":false}`) }},
		{AdoptPackageMissing, "no nftables", func(_ *testing.T, h *adoptRig) {
			h.packages = strings.Replace(h.packages, "nftables install ok installed\n", "", 1)
		}},
		{AdoptMemory, "4 GiB", func(_ *testing.T, h *adoptRig) { h.env.MemKiB = 4 << 20 }},
		{AdoptProfile, "the standard profile", func(t *testing.T, h *adoptRig) { edit(t, dotEnv(h), "CTRLZ_PROFILE=small", "CTRLZ_PROFILE=standard") }},
		{AdoptDisk, "4 GiB free", func(_ *testing.T, h *adoptRig) { h.free = 4 << 30 }},
		{AdoptArchiveInvalid, "a byte after the archive", func(t *testing.T, h *adoptRig) {
			b, err := os.ReadFile(h.archive)
			if err != nil {
				t.Fatal(err)
			}
			writeAt(t, h.archive, string(b)+"x")
		}},
		{AdoptToolMismatch, "another build of the tool", func(t *testing.T, h *adoptRig) {
			writeAt(t, filepath.Join(h.env.Paths.Proc, "self", "exe"), "an older host tool")
		}},
		{AdoptRootInvalid, "no installed root", func(t *testing.T, h *adoptRig) { remove(t, filepath.Join(h.env.Paths.Trust, "root.json")) }},
		{AdoptGrantMismatch, "another catalog key", func(_ *testing.T, h *adoptRig) {
			h.env.SecretsPublic = func(string) (ed25519.PublicKey, ed25519.PublicKey, error) {
				return h.kit.policyPub, h.kit.policyPub, nil
			}
		}},
		{AdoptCHData, "a ClickHouse migration above the live data that is not reviewed", func(_ *testing.T, h *adoptRig) { h.out["ch-version"] = "2\n" }},
		{AdoptCHForeign, "a planted row policy", func(_ *testing.T, h *adoptRig) { h.out["ch-access"] = "ROW POLICY open ON ctrlz.*\n" }},
		{AdoptCHForeign, "entities that were not read", func(_ *testing.T, h *adoptRig) { delete(h.out, "ch-access") }},
		{AdoptDBForeign, "a setting of ALTER SYSTEM", func(_ *testing.T, h *adoptRig) { h.out["db-foreign"] = "setting|log_statement\n" }},
		{AdoptDBForeign, "a database of another name", func(_ *testing.T, h *adoptRig) { h.out["db-foreign"] = "database|scratch\n" }},
		{AdoptDBForeign, "a list that was not read", func(_ *testing.T, h *adoptRig) { delete(h.out, "db-foreign") }},
		{AdoptDBForeign, "a list that is not understood", func(_ *testing.T, h *adoptRig) { h.out["db-foreign"] = "log_statement\n" }},
		{AdoptCHData, "another ClickHouse image", func(_ *testing.T, h *adoptRig) {
			h.out["stack"] = strings.Replace(h.out["stack"], h.chImage, h.chImage[:strings.Index(h.chImage, "@")]+"@sha256:"+strings.Repeat("0", 64), 1)
		}},
		{AdoptNodeDisconnected, "a stale Heartbeat", func(_ *testing.T, h *adoptRig) {
			h.out["db-nodes"] = strings.Replace(h.out["db-nodes"], "n2|active|7|", "n2|active|60|", 1)
		}},
		{AdoptNodeDisconnected, "no connection of a node", func(_ *testing.T, h *adoptRig) {
			h.out["hub-peers"] = "gateway 172.22.0.1\n0 0 172.22.0.2:9443 198.51.100.101:38348\n"
		}},
		{AdoptNodeSourceUnknown, "a connection from an address of no set", func(_ *testing.T, h *adoptRig) {
			h.out["hub-peers"] += "0 0 172.22.0.2:9443 198.51.100.200:5000\n"
		}},
		{AdoptNodeSourceUnknown, "a node asking for time from its private address", func(_ *testing.T, h *adoptRig) {
			h.out["time-clients"] += "192.0.2.11 9 0 6 - 40 0 0 - -\n"
		}},
		{AdoptSSHPort, "sshd on another port", func(t *testing.T, h *adoptRig) {
			edit(t, filepath.Join(h.env.Paths.Proc, "net", "tcp"), ":0016 ", ":08AE ")
		}},
		{AdoptSSHPort, "sshd configured for a second port", func(_ *testing.T, h *adoptRig) {
			h.sshd = "port 22\nport 2222\nlistenaddress 0.0.0.0:22\nlistenaddress 0.0.0.0:2222\n"
		}},
		{AdoptSSHPort, "ssh.socket on another port", func(_ *testing.T, h *adoptRig) { h.socket = "Listen=[::]:2222 (Stream)\n" }},
		// The socket still listens on 22 and takes 2222 at the next reload: the old way in would be closed after a boot.
		{AdoptSSHPort, "ssh.socket on 22 and a configuration on another port", func(_ *testing.T, h *adoptRig) {
			h.socket, h.sshd = "Listen=[::]:22 (Stream)\n", "port 2222\nlistenaddress 0.0.0.0:2222\n"
		}},
		{AdoptEnrolmentOpen, "an enrolment with no bound address", func(_ *testing.T, h *adoptRig) { h.out["db-enrolments"] = "issued|||f|f\n" }},
		{AdoptChronyDiffers, "a server line the release has not", func(t *testing.T, h *adoptRig) {
			edit(t, h.env.Paths.ChronyConf, "rtcsync", "rtcsync\nserver 203.0.113.9 iburst")
		}},
		{AdoptChronyDiffers, "a directive in the allow directory", func(t *testing.T, h *adoptRig) {
			writeAt(t, filepath.Join(h.env.Paths.ChronyDir, "extra.conf"), "local stratum 1\n")
		}},
		{AdoptChronyAllow, "a node chrony does not let in", func(t *testing.T, h *adoptRig) {
			remove(t, filepath.Join(h.env.Paths.ChronyDir, "test-node-1.conf"))
		}},
		{AdoptUpgradeOpen, "an upgrade that has not ended", func(t *testing.T, h *adoptRig) {
			writeAt(t, filepath.Join(h.env.Paths.Ops, UpgradeStateFile), `{"run":"r","kind":"upgrade"}`)
		}},
		{AdoptUnitFailed, "a failed unit of chrony", func(_ *testing.T, h *adoptRig) { h.failed = "chrony-wait.service loaded failed failed x\n" }},
		{AdoptUnitInactive, "the firewall timer off", func(_ *testing.T, h *adoptRig) { h.inactive = "ctrlz-firewall.timer" }},
		{AdoptInputsUnreadable, "the network not read", func(_ *testing.T, h *adoptRig) { h.noNet = true }},
		{AdoptResolverMissing, "a resolver that is a name", func(t *testing.T, h *adoptRig) {
			edit(t, dotEnv(h), "CTRLZ_WORKER_DNS1=203.0.113.53", "CTRLZ_WORKER_DNS1=resolver.example")
		}},
		{AdoptRouterMissing, "no router6 in firewall.nft", func(t *testing.T, h *adoptRig) {
			edit(t, filepath.Join(h.env.Paths.Etc, "firewall.nft"), "define uplink6_router_ll ", "define other ")
		}},
		{AdoptFirewallInvalid, "a table nft refuses", func(_ *testing.T, h *adoptRig) { h.nftErr = errors.New("syntax error") }},
		{AdoptStackDown, "the worker stopped", func(_ *testing.T, h *adoptRig) {
			h.out["stack"] = strings.Replace(h.out["stack"], "worker|running|healthy|", "worker|exited||", 1)
		}},
		{AdoptVolumeMissing, "no spool volume", func(_ *testing.T, h *adoptRig) {
			h.out["volumes"] = strings.Replace(h.out["volumes"], "hub_spool|", "other|", 1)
		}},
		{AdoptVolumeMissing, "the directory of the database is a link", func(t *testing.T, h *adoptRig) {
			point := filepath.Join(h.root, "volumes", "ctrlz_pgdata", "_data")
			if err := os.Rename(filepath.Join(point, "18"), filepath.Join(point, "real18")); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink("real18", filepath.Join(point, "18")); err != nil {
				t.Fatal(err)
			}
		}},
		{AdoptRenewScript, "the renewal script of an earlier version", func(t *testing.T, h *adoptRig) {
			writeAt(t, h.env.Paths.RenewScript, "#!/bin/sh\ncd /opt/ctrlz/deploy/compose\n")
		}},
		{AdoptRenewScript, "no renewal script", func(t *testing.T, h *adoptRig) { remove(t, h.env.Paths.RenewScript) }},
		{AdoptSecretMissing, "a database password gone", func(t *testing.T, h *adoptRig) { remove(t, secret(h, "pg_admin_password")) }},
		{AdoptHostFile, "a host file over its limit", func(t *testing.T, h *adoptRig) {
			writeAt(t, filepath.Join(filepath.Dir(h.env.Host.HostTool.FallbackFile), "stray.tar"), strings.Repeat("x", adoptFileCap+1))
		}},
		{AdoptSecretFile, "a file of the secrets over its limit", func(t *testing.T, h *adoptRig) {
			writeAt(t, secret(h, "old-backup.tar"), strings.Repeat("x", adoptSecretCap+1))
		}},
		{AdoptSecretEmpty, "an empty zone CA key", func(t *testing.T, h *adoptRig) { writeAt(t, secret(h, "zone_ca_key"), "") }},
		{AdoptSecretFile, "a directory at a name", func(t *testing.T, h *adoptRig) {
			remove(t, secret(h, "proof_key"))
			writeAt(t, filepath.Join(secret(h, "proof_key"), "x"), "x")
		}},
		{AdoptSecretsTarget, "a target that is not empty", func(t *testing.T, h *adoptRig) { writeAt(t, filepath.Join(h.env.Paths.Secrets, "old"), "x") }},
		{AdoptHubPin, "a hub key that is not the one in use", func(t *testing.T, h *adoptRig) {
			_, other := ecPEM(t)
			writeAt(t, secret(h, "hub_tls_key"), other)
		}},
		{AdoptNodeCA, "a certificate of another key", func(t *testing.T, h *adoptRig) {
			k, _ := ecPEM(t)
			writeAt(t, secret(h, "node_ca_pem"), caPEM(t, k))
		}},
		{AdoptEnvUnknown, "a key no release reads", func(t *testing.T, h *adoptRig) {
			edit(t, dotEnv(h), "CTRLZ_PROFILE=small", "CTRLZ_PROFILE=small\nCTRLZ_MINE=1")
		}},
	}
	tested := map[string]bool{}
	for _, c := range cases {
		tested[c.word] = true
		t.Run(c.word+"/"+c.name, func(t *testing.T) {
			h := newAdoptRig(t)
			c.break_(t, h)
			r := h.check()
			if got := words(r); !slices.Equal(got, []string{c.word}) {
				t.Errorf("refused with %v, want %s: %+v", got, c.word, r.Refused)
			}
		})
	}
	// A word added to the check without a case here fails.
	src, err := os.ReadFile("adoptcheck.go")
	if err != nil {
		t.Fatal(err)
	}
	all := regexp.MustCompile(`(?m)^\tAdopt[A-Za-z]+\s+= "([a-z0-9_]+)"$`).FindAllStringSubmatch(string(src), -1)
	if len(all) < 30 {
		t.Fatalf("only %d words were found in adoptcheck.go", len(all))
	}
	for _, m := range all {
		if !tested[m[1]] {
			t.Errorf("no case refuses with %s", m[1])
		}
	}
}

// The two statements by which a view is changed below ClickHouse 26.12 (migrations/clickhouse/README.md): it is never altered, it is
// dropped and made again under its name. The CREATE has to name its TO table, so that the rows stay where the old stack reads them,
// and to run as its definer, without which the old hub's user could not insert past it.
var (
	adoptViewDrop = regexp.MustCompile(`^DROP VIEW IF EXISTS ctrlz\.(mv_[a-z_]+)$`)
	adoptViewTo   = regexp.MustCompile(`^CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz\.(mv_[a-z_]+) TO ctrlz\.([a-z0-9_]+)`)
	adoptViewMake = regexp.MustCompile(adoptViewTo.String() + `\s+` +
		`DEFINER = ctrlz_migrator SQL SECURITY DEFINER\s+AS SELECT\s`)
)

// gooseUp is the statements of the Up section of a ClickHouse migration, comment lines left out. ok is false when the file has no Up
// and Down.
func gooseUp(src string) ([]string, bool) {
	_, up, hasUp := strings.Cut(src, "-- +goose Up")
	up, _, hasDown := strings.Cut(up, "-- +goose Down")
	var code []string
	for _, line := range strings.Split(up, "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "--") {
			code = append(code, line)
		}
	}
	var out []string
	for _, st := range strings.Split(strings.Join(code, "\n"), ";") {
		if st = strings.TrimSpace(st); st != "" {
			out = append(out, st)
		}
	}
	return out, hasUp && hasDown
}

// adoptViewsAlone says why statements do more than change views: they must be pairs, the DROP of a view and right after it the CREATE
// of the view of the same name, TO the table that view already wrote to. targets is the TO table of each view as it stood before.
func adoptViewsAlone(statements []string, targets map[string]string) []string {
	var problems []string
	if len(statements) == 0 {
		problems = append(problems, "no statement was read")
	}
	for i := 0; i < len(statements); i++ {
		dropped := adoptViewDrop.FindStringSubmatch(statements[i])
		if dropped == nil {
			problems = append(problems, fmt.Sprintf("does more than change a view: %.80s", statements[i]))
			continue
		}
		var made []string
		if i+1 < len(statements) {
			made = adoptViewMake.FindStringSubmatch(statements[i+1])
		}
		switch {
		case made == nil || made[1] != dropped[1]:
			problems = append(problems, "drops "+dropped[1]+" and does not make it again at once")
			continue
		case targets[made[1]] != made[2]:
			problems = append(problems, "makes "+made[1]+" write to another table than before: "+made[2])
		}
		i++
	}
	return problems
}

// adoptCHExpand is a promise about the old stack: each migration in it changes how views write and nothing else. Mutation: putting a
// migration that creates, alters or fills a table into the list, or one that leaves a view dropped.
func TestAdoptCHExpandChangesViewsAlone(t *testing.T) {
	entries, err := fs.ReadDir(chmigrations.Migrations, ".")
	if err != nil {
		t.Fatal(err)
	}
	expand := adoptCHExpand()
	// ReadDir sorts by name and the names start with the padded number, so targets holds the views as they were before each file.
	targets, seen := map[string]string{}, 0
	for _, e := range entries {
		n, _, _ := strings.Cut(e.Name(), "_")
		v, err := strconv.ParseInt(n, 10, 64)
		if err != nil {
			continue
		}
		b, err := fs.ReadFile(chmigrations.Migrations, e.Name())
		if err != nil {
			t.Fatal(err)
		}
		statements, ok := gooseUp(string(b))
		if slices.Contains(expand, v) {
			seen++
			if !ok {
				t.Fatalf("%s has no Up and Down", e.Name())
			}
			for _, p := range adoptViewsAlone(statements, targets) {
				t.Errorf("%s %s", e.Name(), p)
			}
		}
		for _, st := range statements {
			if m := adoptViewTo.FindStringSubmatch(st); m != nil {
				targets[m[1]] = m[2]
			}
		}
	}
	if seen != len(expand) {
		t.Errorf("%d of the %d migrations of adoptCHExpand were read", seen, len(expand))
	}
}

// The rule itself, against the changes it must not let through.
func TestAdoptViewsAloneRefuses(t *testing.T) {
	const (
		drop  = "DROP VIEW IF EXISTS ctrlz.mv_a"
		again = "CREATE MATERIALIZED VIEW IF NOT EXISTS ctrlz.mv_a TO ctrlz.agg_a\nDEFINER = ctrlz_migrator SQL SECURITY DEFINER\nAS SELECT\n 1"
	)
	targets := map[string]string{"mv_a": "agg_a"}
	if p := adoptViewsAlone([]string{drop, again}, targets); len(p) != 0 {
		t.Errorf("the pair was refused: %q", p)
	}
	for name, statements := range map[string][]string{
		"nothing":                        nil,
		"a drop alone":                   {drop},
		"a create alone":                 {again},
		"an alter of a view":             {"ALTER TABLE ctrlz.mv_a MODIFY QUERY SELECT 1"},
		"a column":                       {drop, again, "ALTER TABLE ctrlz.dns_raw ADD COLUMN x UInt8"},
		"an insert between the two":      {drop, "INSERT INTO ctrlz.agg_a SELECT 1", again},
		"a dropped table":                {"DROP TABLE IF EXISTS ctrlz.mv_a", again},
		"another name":                   {drop, strings.Replace(again, "ctrlz.mv_a", "ctrlz.mv_b", 1)},
		"another target":                 {drop, strings.Replace(again, "ctrlz.agg_a", "ctrlz.agg_b", 1)},
		"a view with storage of its own": {drop, strings.Replace(again, "TO ctrlz.agg_a", "ENGINE = MergeTree ORDER BY tuple()", 1)},
		"a view run as its invoker":      {drop, strings.Replace(again, "DEFINER = ctrlz_migrator SQL SECURITY DEFINER\n", "", 1)},
	} {
		if p := adoptViewsAlone(statements, targets); len(p) == 0 {
			t.Errorf("%s was let through", name)
		}
	}
}

// Data that already has the newest migration passes with no word about it.
func TestAdoptCheckWithTheNewestClickHouseData(t *testing.T) {
	h := newAdoptRig(t)
	h.out["ch-version"] = "4\n"
	r := h.check()
	if len(r.Refused) != 0 || strings.Contains(strings.Join(r.Notes, "\n"), "ClickHouse migration") {
		t.Errorf("refused %+v, notes %q", r.Refused, r.Notes)
	}
}

// A node's name is an admin's free text: the refusal holds it quoted beside the id. Mutation: printing the name as it came.
func TestAdoptCheckNamesANodeSafely(t *testing.T) {
	h := newAdoptRig(t)
	h.out["db-nodes"] = strings.Replace(h.out["db-nodes"], "n2|active|7|", "n2|active|60|", 1)
	h.out["db-nodes"] = strings.Replace(h.out["db-nodes"], "|node-2", "|x\x1b[2J\"y", 1)
	r := h.check()
	if len(r.Refused) != 1 || r.Refused[0].Detail != `node n2 ("x\x1b[2J\"y") has sent no Heartbeat within 60 s` {
		t.Errorf("refused %+v", r.Refused)
	}
}

// The hub writes last_heartbeat_at at most every hubtel.BeatEvery (30 s) and a node speaks every 5 s, so 59 s is a healthy node and 60 s is not.
// Mutation: a limit at the write pace, which refused six of the VM lab's ten starts with both nodes serving.
func TestAdoptCheckTakesANodeJustBeforeItsNextWrite(t *testing.T) {
	for _, c := range []struct {
		age     string
		refused int
	}{{"30", 0}, {"40", 0}, {"59", 0}, {"60", 1}, {"-1", 1}} {
		h := newAdoptRig(t)
		h.out["db-nodes"] = strings.Replace(h.out["db-nodes"], "n2|active|7|", "n2|active|"+c.age+"|", 1)
		if r := h.check(); len(r.Refused) != c.refused {
			t.Errorf("age %s: refused %+v, want %d", c.age, r.Refused, c.refused)
		}
	}
}

// A link that can not be looked at is not a conversion that happened. A NUL in the path makes every system refuse the look. Mutation:
// reading any error but "not there" as adopted, which ends `check` with 0 on a panel that was never converted.
func TestAdoptCheckUnreadableCurrent(t *testing.T) {
	h := newAdoptRig(t)
	h.env.Paths.Opt += "\x00"
	r := h.check()
	if r.Adopted || len(r.Refused) == 0 || r.Refused[0].Word != AdoptLeftover || !strings.Contains(r.Refused[0].Detail, "current") {
		t.Errorf("adopted %v, refused %+v", r.Adopted, r.Refused)
	}
}

// A release in use ends the check before anything is asked. Mutation: going on would ask the programs of a converted host.
func TestAdoptCheckAlreadyAdopted(t *testing.T) {
	h := newAdoptRig(t)
	writeAt(t, filepath.Join(h.env.Paths.Opt, "current", "x"), "x")
	writeAt(t, filepath.Join(h.env.Paths.Ops, "adopt.json"),
		`{"run":"r","release":"26.12.1","started_at":"2026-12-04T01:00:00Z","result":"adopted","finished_at":"2026-12-04T01:10:00Z"}`)
	r := h.check()
	if !r.Adopted || r.Release != "26.12.1" || r.AdoptedAt != "2026-12-04T01:10:00Z" || len(r.Refused) != 0 || len(h.calls) != 0 {
		t.Errorf("report %+v after calls %v", r, h.calls)
	}
}

// snapshot is every file under dir with its mode, time and content.
func snapshot(t *testing.T, dir string) string {
	t.Helper()
	var b strings.Builder
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		b.WriteString(p + " " + info.Mode().String())
		if !d.IsDir() {
			content, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(content)
			b.WriteString(" " + info.ModTime().String() + " " + hex.EncodeToString(sum[:]))
		}
		b.WriteString("\n")
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// `check` runs while the panel serves users. Every program call it makes is in this list of reads, and no file of the host is made,
// changed or removed. Mutation: a `systemctl restart`, an `nft -f` without -c, a new verb of the script, or a file written by the check
// fails here. That each verb of the script only reads is TestHostAdoptScriptOnlyReads of internal/lint.
func TestAdoptCheckOnlyReads(t *testing.T) {
	h := newAdoptRig(t)
	before := snapshot(t, h.root)
	if r := h.check(); len(r.Refused) != 0 {
		t.Fatalf("refused, so not every call was made: %+v", r.Refused)
	}
	if after := snapshot(t, h.root); after != before {
		t.Errorf("the host changed:\n%s\n---\n%s", before, after)
	}
	allowed := []string{
		`dpkg-query -W -f \$\{Package\} \$\{Status\}\n`,
		`systemctl list-units --failed --all --plain --no-legend --no-pager`,
		`systemctl is-active --quiet [a-z-]+\.(service|timer)`,
		`systemctl is-active --quiet ssh\.socket`,
		`sshd -T`,
		`ip -j addr show`,
		`ip -j -[46] route show table main`,
		`nft -c -f -`,
		`sh host-adopt (stack|volumes|db-nodes|db-enrolments|db-hold|db-foreign|ch-version|ch-access|hub-peers|time-clients|hub-pin)`,
	}
	for i, a := range allowed {
		allowed[i] = `(?:` + a + `)`
	}
	re := regexp.MustCompile(`^(?:` + strings.Join(allowed, "|") + `)$`)
	for _, c := range h.calls {
		if !re.MatchString(strings.ReplaceAll(c, "\n", `\n`)) && !strings.HasPrefix(c, "dpkg-query -W -f ") {
			t.Errorf("not a read: %q", c)
		}
	}
	if len(h.calls) < 15 {
		t.Errorf("only %d calls: %v", len(h.calls), h.calls)
	}
}

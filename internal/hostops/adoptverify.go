package hostops

// The checks that decide (P7 panel conversion 8): all from the host itself, behind the gate. Checks 3, 4 and 7 are step 8, made before
// an application runs, while nothing can write; the others are step 10. One red check starts the way back, and its closed word goes
// into adopt.json.

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adoptschema"
)

const (
	// adoptSeenWait is how long every node has to dial again after the record of dials was emptied: 30 s backoff and 20 % jitter
	// make 36 s (7 item 3).
	adoptSeenWait = 45 * time.Second
	adoptPoll     = 2 * time.Second
	// adoptFirewallWait is how long the new worker's node file and a firewall run on it may take.
	adoptFirewallWait = 40 * time.Second
	adoptHealthWithin = 40 * time.Second
)

// checkDatabase is checks 3, 4 and 7.
func (j *adoptJob) checkDatabase(ctx context.Context) error {
	out, err := j.verb(ctx, 30*time.Second, "db-schema")
	if err != nil {
		return adoptCode("schema_version", err)
	}
	min, version, ok := strings.Cut(strings.TrimSpace(out), "|")
	low, lerr := strconv.ParseInt(min, 10, 64)
	have, herr := strconv.ParseInt(version, 10, 64)
	if !ok || lerr != nil || herr != nil || have != j.k.Info.Code || low > have {
		return adoptCode("schema_version", fmt.Errorf("the schema is not the release's: it wants version %d", j.k.Info.Code))
	}

	out, err = j.verb(ctx, 30*time.Second, "counts")
	if err != nil {
		return adoptCode("counts_differ", err)
	}
	got, ok := parseAdoptCounts(out)
	if f := j.store.Load(); !ok || len(f.State.Counts) == 0 || !maps.Equal(adoptCountMap(got), f.State.Counts) {
		return adoptCode("counts_differ", errors.New("the rows of the copy are not those of the old database"))
	}

	var d adoptschema.Dump
	if d.Schema, err = j.verb(ctx, 70*time.Second, "schema-dump"); err != nil {
		return adoptCode("schema_differ", err)
	}
	if d.Roles, err = j.verb(ctx, 70*time.Second, "schema-roles"); err != nil {
		return adoptCode("schema_differ", err)
	}
	if !adoptSchemaRead(d) || adoptschema.Hash(d) != j.prepared.SchemaSHA256 {
		return adoptCode("schema_differ", errors.New("the schema is not the one the rehearsal migrated to"))
	}
	return nil
}

// checkStack is the other checks. Those that answer at once come first, so that a red one does not cost the wait for the nodes.
func (j *adoptJob) checkStack(ctx context.Context) error {
	for _, check := range []func(context.Context) error{
		j.checkFirewall, j.checkHub, j.checkKeys, j.checkWebCerts, j.checkServices, j.checkAudit, j.checkNodes,
	} {
		if err := check(ctx); err != nil {
			return err
		}
	}
	return nil
}

// checkFirewall is check 9.
func (j *adoptJob) checkFirewall(ctx context.Context) error {
	if err := adoptFirewallStands(ctx, j.env.Run); err != nil {
		return err
	}
	out, err := j.env.Run.Run(ctx, "systemctl", "list-units", "--failed", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		return adoptCode("unit_failed", errors.New("the failed units were not listed"))
	}
	for _, line := range strings.Split(string(out), "\n") {
		if f := strings.Fields(line); len(f) > 0 && !slices.Contains(j.report.FailedBaseline, f[0]) {
			return adoptCode("unit_failed", fmt.Errorf("the unit %s has failed", f[0]))
		}
	}
	return nil
}

// checkHub is check 2: the pin of step 4, and a certificate of the node CA for each name of the hub.
func (j *adoptJob) checkHub(ctx context.Context) error {
	out, err := j.verb(ctx, 30*time.Second, "hub-pin")
	if err != nil {
		return adoptCode("hub_pin_differs", err)
	}
	pin, err := adoptPinHex(out)
	if err != nil || pin != j.store.Load().State.HubPin {
		return adoptCode("hub_pin_differs", errors.New("the hub's pin is not the one of before"))
	}
	b, err := readCapped(filepath.Join(j.env.Paths.Secrets, "node_ca_pem"), 1<<20)
	if err != nil {
		return adoptCode("hub_cert_chain", errors.New("node_ca_pem does not read"))
	}
	roots := x509.NewCertPool()
	for block, rest := pem.Decode(b); block != nil; block, rest = pem.Decode(rest) {
		c, err := x509.ParseCertificate(block.Bytes)
		if err == nil && block.Type == "CERTIFICATE" {
			roots.AddCert(c)
		}
	}
	dial := j.env.HubChain
	if dial == nil {
		dial = LocalHubChain
	}
	certs, err := dial(ctx)
	if err != nil || len(certs) == 0 {
		return adoptCode("hub_cert_chain", errors.New("the hub showed no certificate"))
	}
	inter := x509.NewCertPool()
	for _, c := range certs[1:] {
		inter.AddCert(c)
	}
	names := adoptEnvHostList(j.env, "CTRLZ_HUB_HOST")
	if len(names) == 0 {
		return adoptCode("hub_cert_chain", errors.New("compose.env names no hub host"))
	}
	for _, name := range names {
		if _, err := certs[0].Verify(x509.VerifyOptions{
			DNSName: name, Roots: roots, Intermediates: inter, CurrentTime: j.env.Now(),
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return adoptCode("hub_cert_chain", fmt.Errorf("the certificate of the hub does not hold for %s", name))
		}
	}
	return nil
}

// adoptEnvHostList are the comma separated names of one line of compose.env.
func adoptEnvHostList(env AdoptWindowEnv, key string) []string {
	b, err := readCapped(filepath.Join(env.Host.Etc, "compose.env"), 1<<20)
	if err != nil {
		return nil
	}
	var out []string
	for _, h := range strings.Split(adoptEnvValue(string(b), key), ",") {
		if h = strings.TrimSpace(h); h != "" {
			out = append(out, h)
		}
	}
	return out
}

// adoptEnvValue is the value of the last line `key=` of an env file.
func adoptEnvValue(text, key string) string {
	v := ""
	for _, line := range strings.Split(text, "\n") {
		if k, val, ok := strings.Cut(strings.TrimSpace(line), "="); ok && k == key {
			v = strings.Trim(val, `"'`)
		}
	}
	return v
}

// checkKeys is check 5: the files the containers mount are the old keys, and the stored values open with them.
func (j *adoptJob) checkKeys(ctx context.Context) error {
	old, err := adoptOldHashes(filepath.Join(j.env.Paths.Opt, "secrets"))
	if err != nil {
		return adoptCode("kek_differs", errors.New("the old key files do not read"))
	}
	for _, name := range slices.Sorted(maps.Keys(old)) {
		got, err := adoptFileSHA(filepath.Join(j.env.Paths.Secrets, name))
		if err != nil || got != old[name] {
			return adoptCode("kek_differs", fmt.Errorf("%s is not the old file", name))
		}
	}
	out, err := j.verb(ctx, 40*time.Second, "keys-status")
	if err != nil {
		return adoptCode("kek_unreadable", err)
	}
	if !adoptKeysOpen(out) {
		return adoptCode("kek_unreadable", errors.New("`keys status admin_totp` does not say that all values open"))
	}
	return nil
}

// adoptKeysOpen reads the answer of `ctrlz-admin keys status admin_totp`, whose exit code alone does not say it: the line of the
// column says "no rows", or every part of it ends "(all open)" and no header was unreadable.
func adoptKeysOpen(out string) bool {
	const column = "admin_users.totp_secret_ct:"
	for _, line := range strings.Split(out, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), column)
		if !ok {
			continue
		}
		if rest = strings.TrimSpace(rest); rest == "no rows" {
			return true
		}
		for _, part := range strings.Split(rest, ", ") {
			if !strings.HasSuffix(part, " (all open)") {
				return false
			}
		}
		return true
	}
	return false
}

// adoptWebHosts are the names whose certificate must not change: the panel, the admin and the claim host of the panel's settings.
func adoptWebHosts(envText string) []string {
	var out []string
	for _, key := range []string{"CTRLZ_PANEL_HOST", "CTRLZ_ADMIN_HOST", "CLAIM_HOST"} {
		if h := adoptEnvValue(envText, key); h != "" && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	return out
}

// webCerts is the SHA-256 of the certificate shown for each host, in hex.
func webCerts(ctx context.Context, env AdoptWindowEnv, hosts []string) (map[string]string, error) {
	get := env.WebCert
	if get == nil {
		get = LocalWebCert
	}
	out := map[string]string{}
	for _, h := range hosts {
		sum, err := get(ctx, h)
		if err != nil || len(sum) != sha256.Size {
			return nil, fmt.Errorf("no certificate was shown for %s", h)
		}
		out[h] = hex.EncodeToString(sum)
	}
	if len(out) == 0 {
		return nil, errors.New("the settings name no web host")
	}
	return out, nil
}

// checkWebCerts is check 6. Caddy may need a moment after its start for the first handshake.
func (j *adoptJob) checkWebCerts(ctx context.Context) error {
	var last error
	for range 5 {
		got, err := webCerts(ctx, j.env, slices.Sorted(maps.Keys(j.certs)))
		if err == nil {
			if maps.Equal(got, j.certs) {
				return nil
			}
			return adoptCode("web_cert_differs", errors.New("a web host shows another certificate than before"))
		}
		last = err
		if err := j.env.sleep(ctx, adoptPoll); err != nil {
			break
		}
	}
	return adoptCode("web_cert_differs", last)
}

// checkServices is check 1: the end test of `upgrade`.
func (j *adoptJob) checkServices(ctx context.Context) error {
	env := j.env
	h := HealthEnv{
		Compose: env.Compose(j.k.Dir),
		Ready:   func(ctx context.Context) error { return env.Script.Do(ctx, "ready", j.k.Dir) },
		Hosts: func() (string, string, error) {
			b, err := os.ReadFile(filepath.Join(env.Host.Etc, "compose.env"))
			if errors.Is(err, fs.ErrNotExist) || err != nil {
				return "", "", errors.New("compose.env is not readable")
			}
			return adoptEnvValue(string(b), "CTRLZ_PANEL_HOST"), adoptEnvValue(string(b), "CTRLZ_ADMIN_HOST"), nil
		},
		GET: env.GET,
		LeaseLive: func(ctx context.Context) (bool, error) {
			out, err := j.verb(ctx, 30*time.Second, "db-lease")
			return strings.TrimSpace(out) == "1", err
		},
		HubPin: func(ctx context.Context) ([]byte, error) {
			out, err := j.verb(ctx, 30*time.Second, "hub-pin")
			if err != nil {
				return nil, err
			}
			pin, err := adoptPinHex(out)
			if err != nil {
				return nil, err
			}
			return hex.DecodeString(pin)
		},
		HubSPKI: env.HubSPKI, Now: env.Now,
		Sleep:  func(d time.Duration) { _ = env.sleep(ctx, d) },
		Within: adoptHealthWithin, Every: adoptPoll,
	}
	if err := CheckServices(ctx, h); err != nil {
		return adoptCode("services_unhealthy", err)
	}
	return nil
}

// checkAudit is check 10: the log of the copy still holds the head that the old database had.
func (j *adoptJob) checkAudit(ctx context.Context) error {
	head := j.store.Load().State.AuditHead
	if head == "" {
		return adoptCode("audit_broken", errors.New("no head was recorded"))
	}
	if _, err := adoptVerb(ctx, j.env.Run, 70*time.Second, strings.NewReader(head+"\n"), "audit-verify"); err != nil {
		return adoptCode("audit_broken", err)
	}
	return nil
}

// checkNodes is check 8, in the order of 7 item 3: the new worker's node file and a firewall run on it, the path unit and the timer
// waiting, every node's address in the new set, and then a new dial of every node after the record was emptied.
func (j *adoptJob) checkNodes(ctx context.Context) error {
	if err := j.awaitNodeFile(ctx); err != nil {
		return err
	}
	for _, u := range []string{adoptFirewallPath, adoptFirewallTimer} {
		if err := j.awaitWaiting(ctx, u); err != nil {
			return err
		}
	}
	peers := j.store.Load().State.Peers
	lost := func(why string, missing []string) error {
		return adoptCode("node_source_lost", fmt.Errorf("%s: %s", why, strings.Join(missing, " ")))
	}
	missing, err := j.notInSets(ctx, Table, "src9443", peers)
	if err != nil {
		return adoptCode("node_source_lost", err)
	}
	if len(missing) > 0 {
		return lost("the new firewall does not let a node in", missing)
	}
	for _, fam := range []string{"4", "6"} {
		if _, err := j.env.Run.Run(ctx, "nft", "flush", "set", "inet", AdoptGateTable, "seen9443_"+fam); err != nil {
			return adoptCode("node_source_lost", errors.New("the record of the dials was not emptied"))
		}
	}
	for waited := time.Duration(0); ; waited += adoptPoll {
		if missing, err = j.notInSets(ctx, AdoptGateTable, "seen9443", peers); err != nil {
			return adoptCode("node_source_lost", err)
		}
		if len(missing) == 0 {
			return nil
		}
		if waited >= adoptSeenWait {
			return lost("a node has not dialled again", missing)
		}
		if err := j.env.sleep(ctx, adoptPoll); err != nil {
			return lost("a node has not dialled again", missing)
		}
	}
}

// awaitNodeFile waits for a firewall run that loaded a node file written after the applications started: only the new worker writes
// one then.
func (j *adoptJob) awaitNodeFile(ctx context.Context) error {
	since := j.appsAt.Truncate(time.Second)
	for waited := time.Duration(0); ; waited += adoptPoll {
		st := readState(j.env.Host.Firewall.StateDir)
		if st.Sets != nil && !st.Sets.WrittenAt.Before(since) && !st.CheckedAt.Before(st.Sets.WrittenAt.Truncate(time.Second)) &&
			!slices.ContainsFunc(st.Failures, adoptTableFailure) {
			return nil
		}
		if waited >= adoptFirewallWait {
			break
		}
		if err := j.env.sleep(ctx, adoptPoll); err != nil {
			break
		}
	}
	return adoptCode("firewall_bad", errors.New("no firewall run has loaded a node file of the new worker"))
}

// adoptTableFailure says a failure of a firewall run is about the table or the node file, not about something beside them.
func adoptTableFailure(f string) bool {
	return strings.HasPrefix(f, "firewall.nft") || strings.HasPrefix(f, "nodes.json") || strings.HasPrefix(f, "the loaded table")
}

func (j *adoptJob) awaitWaiting(ctx context.Context, unit string) error {
	for waited := time.Duration(0); ; waited += adoptPoll {
		out, err := j.env.Run.Run(ctx, "systemctl", "show", unit, "--property=ActiveState", "--property=SubState")
		p := unitProperties(out)
		if err == nil && p["ActiveState"] == "active" && p["SubState"] == "waiting" {
			return nil
		}
		// The path unit reads "running" while the service it started is at work.
		if waited >= adoptFirewallWait {
			break
		}
		if err := j.env.sleep(ctx, adoptPoll); err != nil {
			break
		}
	}
	return adoptCode("firewall_bad", fmt.Errorf("%s is not waiting", unit))
}

// notInSets returns the addresses of peers that are in neither name_4 nor name_6 of a table.
func (j *adoptJob) notInSets(ctx context.Context, table, name string, peers []string) ([]string, error) {
	have := map[netip.Addr]bool{}
	for _, fam := range []string{"4", "6"} {
		out, err := j.env.Run.Run(ctx, "nft", "list", "set", "inet", table, name+"_"+fam)
		if err != nil {
			return nil, fmt.Errorf("the set %s_%s was not listed", name, fam)
		}
		for _, a := range adoptSetElements(string(out)) {
			have[a] = true
		}
	}
	var missing []string
	for _, p := range peers {
		a, err := netip.ParseAddr(p)
		if err != nil || !have[a.Unmap()] {
			missing = append(missing, p)
		}
	}
	return missing, nil
}

// adoptSetElements reads the addresses of an `nft list set` listing. An element may carry words of its own behind the address.
func adoptSetElements(listing string) []netip.Addr {
	_, rest, ok := strings.Cut(listing, "elements = {")
	if !ok {
		return nil
	}
	body, _, ok := strings.Cut(rest, "}")
	if !ok {
		return nil
	}
	var out []netip.Addr
	for _, el := range strings.Split(body, ",") {
		if f := strings.Fields(el); len(f) > 0 {
			if a, err := netip.ParseAddr(f[0]); err == nil {
				out = append(out, a.Unmap())
			}
		}
	}
	return out
}

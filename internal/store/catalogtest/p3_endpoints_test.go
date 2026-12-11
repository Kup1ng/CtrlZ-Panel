package catalogtest_test

import (
	"encoding/json"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/appleprofile"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// Tests of migrations 0075 (schema) and 0076 (seed), docs/specs/p3-endpoints.md 2.2 and 2.3. Two tenants
// everywhere a tenant reads or writes.

// endpointTypes is the list of Plan.md "Endpoint" findings, in the order of the menu (T-219). It is written out
// here and not read from the seed file, so a change of the file that drops or reorders a type fails.
var endpointTypes = []struct{ key, name string }{
	{"windows", "Windows"}, {"mac", "Mac"}, {"linux", "Linux"}, {"ios", "iOS"}, {"android", "Android"},
	{"chrome", "Chrome"}, {"firefox", "Firefox"}, {"edge", "Edge"}, {"brave", "Brave"}, {"other_browser", "Other Browser"},
	{"apple_tv", "Apple TV"}, {"android_tv", "Android TV"}, {"fire_tv", "Fire TV"}, {"samsung_tv", "Samsung TV"}, {"other_tv", "Other TV"},
	{"asus_merlin", "Asus Merlin"}, {"dd_wrt", "DD-WRT"}, {"firewalla", "Firewalla"}, {"fresh_tomato", "Fresh Tomato"},
	{"gl_inet", "GL.iNet"}, {"openwrt", "OpenWRT"}, {"opnsense", "OPNsense"}, {"pfsense", "pfSense"}, {"synology", "Synology"},
	{"ubiquiti", "Ubiquiti"}, {"windows_server", "Windows Server"}, {"generic_linux", "Generic Linux"}, {"tailscale", "Tailscale"},
	{"other_router", "Other Router"}, {"other_endpoint", "Other Endpoint"},
}

// TestEndpointTypesSeed: the 30 types in the order of the menu, each with a generic device icon.
func TestEndpointTypesSeed(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	if len(endpointTypes) != 30 {
		t.Fatalf("the test lists %d types, want 30", len(endpointTypes))
	}
	rows, err := h.super.Query(h.ctx, `SELECT key, name_en, name_fa, position, icon FROM ctrlz.endpoint_types WHERE position < 99 ORDER BY position`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	generic := map[string]bool{"computer": true, "phone": true, "tablet": true, "browser": true, "tv": true, "router": true, "server": true, "network": true}
	i := 0
	for rows.Next() {
		var key, en, fa, icon string
		var pos int
		if err := rows.Scan(&key, &en, &fa, &pos, &icon); err != nil {
			t.Fatal(err)
		}
		if i >= len(endpointTypes) {
			t.Fatalf("an extra type %q", key)
		}
		if w := endpointTypes[i]; key != w.key || en != w.name || pos != i+1 {
			t.Errorf("type %d is %q %q at %d, want %q %q at %d", i+1, key, en, pos, w.key, w.name, i+1)
		}
		if strings.TrimSpace(fa) == "" {
			t.Errorf("type %q has no Persian name", key)
		}
		if !generic[icon] {
			t.Errorf("type %q has icon %q, which is not a generic device icon", key, icon)
		}
		i++
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if i != 30 {
		t.Errorf("%d types seeded, want 30", i)
	}
	// The icon is a slug and is never empty.
	for _, bad := range []string{"", "Computer", "a b", "x/y", strings.Repeat("a", 33)} {
		if code := h.try("", nil, `INSERT INTO ctrlz.endpoint_types (key, name_en, name_fa, position, icon) VALUES ('t_bad', 'x', 'x', 100, $1)`, bad); code != "23514" {
			t.Errorf("icon %q: SQLSTATE %q, want 23514", bad, code)
		}
	}
	if code := h.try("", nil, `INSERT INTO ctrlz.endpoint_types (key, name_en, name_fa, position) VALUES ('t_bad', 'x', 'x', 100)`); code != "23502" {
		t.Errorf("a type with no icon: SQLSTATE %q, want 23502", code)
	}
}

// TestCommonDomainsSeed: version 0 is the seed's, every entry is a name the Apple builder accepts, and the tenant
// reads the list and the state of a catalog version but not its key.
func TestCommonDomainsSeed(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	common := h.column(`SELECT pattern FROM ctrlz.catalog_common_domains WHERE version = 0 ORDER BY pattern`)
	if len(common) == 0 {
		t.Fatal("version 0 of the common domains is empty")
	}
	for _, want := range []string{"local", "lan", "home.arpa", "captive.apple.com", "detectportal.firefox.com", "www.msftconnecttest.com", "connectivitycheck.gstatic.com"} {
		found := false
		for _, c := range common {
			found = found || c == want
		}
		if !found {
			t.Errorf("version 0 lacks %q", want)
		}
	}
	// The Apple builder takes the list as it is: a name it refuses would fail every profile that excludes the common
	// domains, and an expanded list is bounded.
	p, err := appleprofile.Expand(appleprofile.Request{Protocol: "doh", ExcludeCommon: true}, common)
	if err != nil {
		t.Fatalf("the builder refuses the seeded common domains: %v", err)
	}
	if len(p.ExcludedDomains) != len(common) {
		t.Errorf("%d domains expanded from %d seeded", len(p.ExcludedDomains), len(common))
	}
	// No import writes version 0, and none of 0 or less exists.
	if code := h.try("", nil, `INSERT INTO ctrlz.catalog_versions (version, key) VALUES (0, '\x01')`); code != "23514" {
		t.Errorf("catalog version 0: SQLSTATE %q, want 23514", code)
	}
	if code := h.try("", nil, `INSERT INTO ctrlz.catalog_versions (version, key) VALUES (-1, '\x01')`); code != "23514" {
		t.Errorf("catalog version -1: SQLSTATE %q, want 23514", code)
	}
	if _, err := h.super.Exec(h.ctx, `INSERT INTO ctrlz.catalog_versions (version, key, state) VALUES (1, '\x0101', 'current')`); err != nil {
		t.Fatal(err)
	}
	for _, who := range []uuid.UUID{h.A.Tenant, h.B.Tenant} {
		g := who.String()
		if code := h.try("tenant", &g, `SELECT count(*) FROM ctrlz.catalog_common_domains`); code != "" {
			t.Errorf("the tenant cannot read the common domains: %s", code)
		}
		if code := h.try("tenant", &g, `SELECT version, state FROM ctrlz.catalog_versions`); code != "" {
			t.Errorf("the tenant cannot read the state of a catalog version: %s", code)
		}
		if code := h.try("tenant", &g, `SELECT key FROM ctrlz.catalog_versions`); code != "42501" {
			t.Errorf("the tenant reads a catalog version key: %q", code)
		}
		if code := h.try("tenant", &g, `INSERT INTO ctrlz.catalog_common_domains (version, pattern) VALUES (7, 'x.example')`); code != "42501" {
			t.Errorf("the tenant writes a common domain: %q", code)
		}
	}
}

// TestLinkTokenColumns: params and via_share_id of the download links, and the expiry of the three bearer tables.
func TestLinkTokenColumns(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B

	if got := h.str(`SELECT column_default FROM information_schema.columns WHERE table_schema = 'ctrlz' AND table_name = 'profile_download_tokens' AND column_name = 'max_uses'`); got != "3" {
		t.Errorf("a download link has %s uses by default, want 3 (D31)", got)
	}
	for _, col := range [][2]string{{"profile_download_tokens", "params"}, {"api_tokens", "expires_at"}} {
		var def *string
		var null string
		if err := h.super.QueryRow(h.ctx, `SELECT column_default, is_nullable FROM information_schema.columns WHERE table_schema = 'ctrlz' AND table_name = $1 AND column_name = $2`, col[0], col[1]).Scan(&def, &null); err != nil {
			t.Fatal(err)
		}
		if def != nil || null != "NO" {
			t.Errorf("%s.%s must be NOT NULL with no default (the writer states it), got default %v nullable %s", col[0], col[1], def, null)
		}
	}

	share := func(who uuid.UUID, endpoint uuid.UUID, tag string) uuid.UUID {
		var id uuid.UUID
		if err := h.super.QueryRow(h.ctx, `INSERT INTO ctrlz.setup_share_tokens (tenant_id, endpoint_id, token_hash, expires_at) VALUES ($1, $2, convert_to($3, 'UTF8'), now() + interval '1 day') RETURNING id`, who, endpoint, tag).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	link := func(who, endpoint uuid.UUID, tag string, via any, params string) error {
		_, err := h.super.Exec(h.ctx, `INSERT INTO ctrlz.profile_download_tokens (tenant_id, endpoint_id, params, params_hash, token_hash, expires_at, via_share_id) VALUES ($1, $2, $3::jsonb, '\x01', convert_to($4, 'UTF8'), now() + interval '15 minutes', $5)`, who, endpoint, params, tag, via)
		return err
	}
	shareA := share(A.Tenant, A.Endpoint, "p3-share-a")
	shareB := share(B.Tenant, B.Endpoint, "p3-share-b")

	if err := link(A.Tenant, A.Endpoint, "p3-link-a1", shareA, `{"protocol":"doh"}`); err != nil {
		t.Fatalf("a link through the tenant's own share link: %v", err)
	}
	if err := link(A.Tenant, A.Endpoint, "p3-link-a2", nil, `{}`); err != nil {
		t.Fatalf("a link with no share link: %v", err)
	}
	// Two tenants: A's link cannot name B's share link, whatever role writes it (the key is composite).
	if err := link(A.Tenant, A.Endpoint, "p3-link-x", shareB, `{}`); err == nil || pgErrCode(err) != "23503" {
		t.Errorf("a link of A through B's share link: %v, want 23503", err)
	}
	// The size bound is on the text of params.
	big := `{"x":"` + strings.Repeat("a", 65536) + `"}`
	if err := link(A.Tenant, A.Endpoint, "p3-link-big", nil, big); err == nil || pgErrCode(err) != "23514" {
		t.Errorf("params over 65,536 bytes: %v, want 23514", err)
	}
	if err := link(A.Tenant, A.Endpoint, "p3-link-ok", nil, `{"x":"`+strings.Repeat("a", 65536-9)+`"}`); err != nil {
		t.Errorf("params of exactly 65,536 bytes: %v", err)
	}

	// Revoking (deleting) a share link deletes the links made through it, and only those.
	if h.one(`SELECT count(*) FROM ctrlz.profile_download_tokens WHERE via_share_id = $1`, shareA) != 1 {
		t.Fatal("the link of A through its share link is missing")
	}
	if _, err := h.super.Exec(h.ctx, `DELETE FROM ctrlz.setup_share_tokens WHERE id = $1`, shareA); err != nil {
		t.Fatal(err)
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.profile_download_tokens WHERE token_hash = convert_to('p3-link-a1', 'UTF8')`); n != 0 {
		t.Errorf("a link outlived its share link: %d", n)
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.profile_download_tokens WHERE token_hash = convert_to('p3-link-a2', 'UTF8')`); n != 1 {
		t.Errorf("a link with no share link was deleted with another: %d", n)
	}

	// The tenant role may write both columns of its own row and sees nothing of the other tenant's.
	a, b := A.Tenant.String(), B.Tenant.String()
	ins := `INSERT INTO ctrlz.profile_download_tokens (tenant_id, endpoint_id, params, params_hash, token_hash, expires_at, via_share_id) VALUES ($1, $2, '{}', '\x01', convert_to($3, 'UTF8'), now() + interval '1 minute', $4)`
	if code := h.try("tenant", &a, ins, A.Tenant, A.Endpoint, "p3-link-t1", nil); code != "" {
		t.Errorf("the tenant inserts its own link: %q", code)
	}
	if code := h.try("tenant", &a, ins, B.Tenant, B.Endpoint, "p3-link-t2", nil); code == "" {
		t.Error("tenant A inserted a link for tenant B")
	}
	if code := h.try("tenant", &a, ins, A.Tenant, A.Endpoint, "p3-link-t3", shareB); code == "" {
		t.Error("tenant A made a link through tenant B's share link")
	}
	if code := h.try("tenant", &b, `INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix, expires_at) VALUES ($1, $2, 'p3', 'read', '\x7b01', 'czt_p', now() + interval '1 day')`, B.Tenant, B.User); code != "" {
		t.Errorf("the tenant inserts its own API token: %q", code)
	}
	if code := h.try("tenant", &b, `INSERT INTO ctrlz.api_tokens (tenant_id, user_id, name, kind, token_hash, token_prefix) VALUES ($1, $2, 'p3', 'read', '\x7b02', 'czt_p')`, B.Tenant, B.User); code != "23502" {
		t.Errorf("an API token with no expiry: %q, want 23502", code)
	}
}

func pgErrCode(err error) string {
	if pe := pgErr(err); pe != nil {
		return pe.Code
	}
	return ""
}

// TestLinkLookupsReturnTenantStatus: both lookups say what state the tenant is in, for the tenant of the value and
// no other (7.1).
func TestLinkLookupsReturnTenantStatus(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B
	lookup := func(fn, value string) (tenant uuid.UUID, status string, found bool) {
		rows, err := h.super.Query(h.ctx, `SELECT tenant_id, status FROM ctrlz_fn.`+fn+`(convert_to($1, 'UTF8'))`, value)
		if err != nil {
			t.Fatalf("%s: %v", fn, err)
		}
		defer rows.Close()
		for rows.Next() {
			if err := rows.Scan(&tenant, &status); err != nil {
				t.Fatal(err)
			}
			found = true
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return
	}
	for _, c := range []struct {
		fn    string
		value string
		who   uuid.UUID
	}{{"auth_share_by_hash", A.Share, A.Tenant}, {"auth_share_by_hash", B.Share, B.Tenant}, {"auth_download_by_hash", A.Download, A.Tenant}, {"auth_download_by_hash", B.Download, B.Tenant}} {
		got, st, ok := lookup(c.fn, c.value)
		if !ok || got != c.who || st != "active" {
			t.Errorf("%s(%s...) = %v %q %v, want %v active", c.fn, c.value[:5], got, st, ok, c.who)
		}
	}
	if _, err := h.super.Exec(h.ctx, `UPDATE ctrlz.tenants SET status = 'suspended' WHERE id = $1`, A.Tenant); err != nil {
		t.Fatal(err)
	}
	for _, fn := range []string{"auth_share_by_hash", "auth_download_by_hash"} {
		value := map[string]string{"auth_share_by_hash": A.Share, "auth_download_by_hash": A.Download}[fn]
		if _, st, ok := lookup(fn, value); !ok || st != "suspended" {
			t.Errorf("%s of a suspended tenant: %q %v, want suspended", fn, st, ok)
		}
		other := map[string]string{"auth_share_by_hash": B.Share, "auth_download_by_hash": B.Download}[fn]
		if _, st, ok := lookup(fn, other); !ok || st != "active" {
			t.Errorf("%s of tenant B after A was suspended: %q %v, want active", fn, st, ok)
		}
	}
	if _, st, ok := lookup("auth_share_by_hash", "no-such-token"); ok {
		t.Errorf("an unknown value resolved: %q", st)
	}
	// A revoked share link still does not resolve.
	if _, err := h.super.Exec(h.ctx, `UPDATE ctrlz.setup_share_tokens SET revoked_at = now() WHERE tenant_id = $1`, B.Tenant); err != nil {
		t.Fatal(err)
	}
	if _, _, ok := lookup("auth_share_by_hash", B.Share); ok {
		t.Error("a revoked share link resolved")
	}
}

// TestEndpointColumnConstraints: the Apple profile staleness columns, and the length bounds.
func TestEndpointColumnConstraints(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B
	a, b := A.Tenant.String(), B.Tenant.String()

	// The tenant writes the three columns together, for its own Endpoint, with a resolver id that has the grammar.
	upd := `UPDATE ctrlz.endpoints SET apple_profile_generated_at = now(), apple_profile_pair_version = 3, apple_profile_resolver_id = $2 WHERE id = $1`
	good := strings.Repeat("b", 26)
	if code := h.try("tenant", &a, upd, A.Endpoint, good); code != "" {
		t.Errorf("the tenant records a download: %q", code)
	}
	for _, bad := range []string{"", "short", strings.Repeat("B", 26), strings.Repeat("1", 26), strings.Repeat("b", 27)} {
		if code := h.try("tenant", &a, upd, A.Endpoint, bad); code != "23514" {
			t.Errorf("resolver id %q: SQLSTATE %q, want 23514", bad, code)
		}
	}
	// B's setting does not reach A's row: the statement changes nothing for another tenant's Endpoint.
	var n int
	if err := h.super.QueryRow(h.ctx, `SELECT count(*) FROM ctrlz.endpoints WHERE id = $1 AND apple_profile_pair_version IS NOT NULL`, A.Endpoint).Scan(&n); err != nil || n != 0 {
		t.Fatalf("the rolled back updates left a value: %d %v", n, err)
	}
	if err := h.tenantExec(B.Tenant, upd, A.Endpoint, good); err != nil {
		t.Fatal(err)
	}
	if err := h.super.QueryRow(h.ctx, `SELECT count(*) FROM ctrlz.endpoints WHERE id = $1 AND apple_profile_pair_version IS NOT NULL`, A.Endpoint).Scan(&n); err != nil || n != 0 {
		t.Errorf("tenant B wrote to tenant A's Endpoint: %d %v", n, err)
	}
	// The compiler does not read them (a resolver id means nothing to a node), the tenant does.
	if code := h.try("compiler", nil, `SELECT apple_profile_resolver_id FROM ctrlz.endpoints`); code != "42501" {
		t.Errorf("the compiler reads the Apple profile resolver id: %q", code)
	}
	if code := h.try("compiler", nil, `SELECT apple_profile_pair_version FROM ctrlz.endpoints`); code != "42501" {
		t.Errorf("the compiler reads the Apple profile pair version: %q", code)
	}
	if code := h.try("tenant", &b, `SELECT apple_profile_resolver_id, apple_profile_pair_version FROM ctrlz.endpoints`); code != "" {
		t.Errorf("the tenant cannot read its Apple profile columns: %q", code)
	}

	// Lengths. 253 is the longest host name, 64 the longest alias and group.
	host := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 61)
	if len(host) != 253 {
		t.Fatalf("test host is %d bytes", len(host))
	}
	insHost := `INSERT INTO ctrlz.endpoint_ddns_hosts (tenant_id, endpoint_id, hostname) VALUES ($1, $2, $3)`
	if code := h.try("", nil, insHost, A.Tenant, A.Endpoint, host); code != "" {
		t.Errorf("a 253 byte host name: %q", code)
	}
	for _, bad := range []string{"", host + "x"} {
		if code := h.try("", nil, insHost, A.Tenant, A.Endpoint, bad); code != "23514" {
			t.Errorf("a host name of %d bytes: %q, want 23514", len(bad), code)
		}
	}
	for _, col := range []string{"alias", "group_name"} {
		q := `UPDATE ctrlz.clients SET ` + col + ` = $2 WHERE tenant_id = $1`
		if code := h.try("", nil, q, A.Tenant, strings.Repeat("ا", 64)); code != "" {
			t.Errorf("%s of 64 characters: %q", col, code)
		}
		if code := h.try("", nil, q, A.Tenant, strings.Repeat("ا", 65)); code != "23514" {
			t.Errorf("%s of 65 characters: %q, want 23514", col, code)
		}
	}
}

// tenantExec runs a statement as the tenant role for a tenant and returns its error. A statement that matches no
// row is not an error.
func (h *harness) tenantExec(tenant uuid.UUID, sql string, args ...any) error {
	s := h.tenantStore()
	return s.WithTenant(h.ctx, tenant, store.TxOpts{}, func(tx store.Tx) error {
		_, err := tx.DB().Exec(tx.Context(), sql, args...)
		return err
	})
}

// TestDDNSHostDoesNotCascade: the key from an authorized IP to its DDNS host no longer cascades (5): deleting a host
// that learned rows is refused at commit, an Endpoint or tenant delete still removes both.
func TestDDNSHostDoesNotCascade(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B
	host := func(who uuid.UUID) uuid.UUID {
		return uuid.MustParse(strings.Replace("00000000-0000-7000-8000-0000000X0d01", "X", map[uuid.UUID]string{A.Tenant: "1", B.Tenant: "2"}[who], 1))
	}
	// The seed has one host and one authorized IP that names it, for each tenant.
	if n := h.one(`SELECT count(*) FROM ctrlz.authorized_ips WHERE ddns_host_id = $1`, host(A.Tenant)); n != 1 {
		t.Fatalf("seed: %d authorized IPs of A's host", n)
	}
	if code := h.commit(`DELETE FROM ctrlz.endpoint_ddns_hosts WHERE id = '` + host(A.Tenant).String() + `'`); code != "23503" {
		t.Errorf("a host delete with learned rows: SQLSTATE %q at commit, want 23503", code)
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.endpoint_ddns_hosts WHERE tenant_id = $1`, A.Tenant); n != 1 {
		t.Errorf("A's host was deleted anyway")
	}
	// The method of 5 removes the rows first, then the host, in one transaction.
	if code := h.commit(
		`DELETE FROM ctrlz.authorized_ips WHERE ddns_host_id = '`+host(A.Tenant).String()+`'`,
		`DELETE FROM ctrlz.endpoint_ddns_hosts WHERE id = '`+host(A.Tenant).String()+`'`); code != "" {
		t.Errorf("the rows first and then the host: %q", code)
	}
	// B's host and rows are untouched by what was done to A's.
	if n := h.one(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1 AND ddns_host_id = $2`, B.Tenant, host(B.Tenant)); n != 1 {
		t.Errorf("B's authorized IP: %d", n)
	}
	// An Endpoint delete cascades to the host and to the rows of the host in one go (the deferred check runs at
	// commit, when both cascades have run), and so does the delete of the tenant.
	if code := h.commit(`DELETE FROM ctrlz.endpoints WHERE id = '` + B.Endpoint.String() + `'`); code != "" {
		t.Errorf("an Endpoint delete whose host learned rows: %q", code)
	}
	if n := h.one(`SELECT count(*) FROM ctrlz.authorized_ips WHERE tenant_id = $1`, B.Tenant); n != 0 {
		t.Errorf("B's authorized IPs outlived their Endpoint: %d", n)
	}
	if code := h.commit(`DELETE FROM ctrlz.tenants WHERE id = '` + A.Tenant.String() + `'`); code != "" {
		t.Errorf("a tenant delete: %q", code)
	}
}

// TestEndpointViews: tenant_endpoint_status has no `configured` and no sealed token, and tenant_profile_counts counts an
// Endpoint once wherever it names the profile.
func TestEndpointViews(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B
	for _, col := range []string{"configured", "doh_token_ct", "doh_token_hash"} {
		if n := h.one(`SELECT count(*) FROM information_schema.columns WHERE table_schema = 'ctrlz' AND table_name = 'tenant_endpoint_status' AND column_name = $1`, col); n != 0 {
			t.Errorf("tenant_endpoint_status still has %s", col)
		}
	}

	read := func(who uuid.UUID, sql string, args ...any) (out []string) {
		s := h.tenantStore()
		if err := s.WithTenant(h.ctx, who, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
			rows, err := tx.DB().Query(tx.Context(), sql, args...)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var v string
				if err := rows.Scan(&v); err != nil {
					return err
				}
				out = append(out, v)
			}
			return rows.Err()
		}); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
		return out
	}

	// The seeded Endpoint has clients and authorized IPs and no query yet: it is Pending, and so is any Endpoint with no
	// query, configured or not (Plan, Endpoint model).
	for _, who := range []uuid.UUID{A.Tenant, B.Tenant} {
		got := read(who, `SELECT status FROM ctrlz.tenant_endpoint_status`)
		if len(got) != 1 || got[0] != "pending" {
			t.Errorf("status of the seeded Endpoint: %v, want [pending]", got)
		}
	}
	if _, err := h.super.Exec(h.ctx, `UPDATE ctrlz.endpoints SET first_query_at = now() WHERE id = $1`, A.Endpoint); err != nil {
		t.Fatal(err)
	}
	if got := read(A.Tenant, `SELECT status FROM ctrlz.tenant_endpoint_status`); len(got) != 1 || got[0] != "active" {
		t.Errorf("status after the first query: %v, want [active]", got)
	}
	if got := read(B.Tenant, `SELECT status FROM ctrlz.tenant_endpoint_status`); len(got) != 1 || got[0] != "pending" {
		t.Errorf("tenant B's status changed with A's: %v", got)
	}

	// endpoint_count. The seed names Profile and Profile2 in the base stack, in a window and in a client of one Endpoint:
	// that is one Endpoint for each, not four.
	count := func(who uuid.UUID, profile uuid.UUID) string {
		got := read(who, `SELECT endpoint_count::text FROM ctrlz.tenant_profile_counts WHERE profile_id = $1`, profile)
		if len(got) != 1 {
			t.Fatalf("no counters of profile %s for tenant %s", profile, who)
		}
		return got[0]
	}
	if c := count(A.Tenant, A.Profile); c != "1" {
		t.Errorf("an Endpoint that names the profile four times counts %s, want 1", c)
	}
	if c := count(A.Tenant, A.Profile2); c != "1" {
		t.Errorf("Profile 2: %s, want 1", c)
	}

	// A profile used only in a schedule window, or only by a client, or in a second slot, or by nobody.
	newProfile := func(name string) uuid.UUID {
		var id uuid.UUID
		if err := h.super.QueryRow(h.ctx, `INSERT INTO ctrlz.profiles (tenant_id, name) VALUES ($1, $2) RETURNING id`, A.Tenant, name).Scan(&id); err != nil {
			t.Fatal(err)
		}
		return id
	}
	unused, window, client, window2, client2 := newProfile("unused"), newProfile("window"), newProfile("client"), newProfile("window2"), newProfile("client2")
	if c := count(A.Tenant, unused); c != "0" {
		t.Errorf("an unused profile counts %s, want 0", c)
	}
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.super.Exec(h.ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO ctrlz.schedule_windows (tenant_id, endpoint_id, minutes, profile_id, profile2_id) VALUES ($1, $2, int4range(120, 180), $3, $4)`, A.Tenant, A.Endpoint, window, window2)
	exec(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, profile_id, profile2_id) VALUES ($1, $2, 'kid', $3, $4)`, A.Tenant, A.Endpoint, client, client2)
	for name, p := range map[string]uuid.UUID{"a window's Profile 1": window, "a window's Profile 2": window2, "a client's Profile 1": client, "a client's Profile 2": client2} {
		if c := count(A.Tenant, p); c != "1" {
			t.Errorf("a profile used only as %s counts %s, want 1", name, c)
		}
	}
	// A second Endpoint using one profile makes two, and B never counts for A.
	var second uuid.UUID
	if err := h.super.QueryRow(h.ctx, `INSERT INTO ctrlz.endpoints (tenant_id, name, type, resolver_id, profile_id) VALUES ($1, 'second', 'doh_client', $2, $3) RETURNING id`, A.Tenant, strings.Repeat("c", 26), A.Profile).Scan(&second); err != nil {
		t.Fatal(err)
	}
	if c := count(A.Tenant, A.Profile); c != "2" {
		t.Errorf("two Endpoints on a profile: %s, want 2", c)
	}
	if c := count(B.Tenant, B.Profile); c != "1" {
		t.Errorf("tenant B's count moved with A's Endpoint: %s", c)
	}
	if got := read(B.Tenant, `SELECT count(*)::text FROM ctrlz.tenant_profile_counts WHERE profile_id = $1`, A.Profile); got[0] != "0" {
		t.Errorf("tenant B sees tenant A's counters: %v", got)
	}
}

// TestProfileCountsCost: a profile read costs a pass over the tenant's rows, not a probe of every client of every
// Endpoint per profile. The tenant has 30 profiles, 20 Endpoints and 10,000 clients that all name one profile; the
// other 29 profiles are named by no client, which is the case where a per-(profile, Endpoint) probe heap-fetches every
// client (about 290,000 tuples). The buffers the read touches are bounded well under that, and the counts are right.
func TestProfileCountsCost(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A := h.A
	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.super.Exec(h.ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	exec(`INSERT INTO ctrlz.profiles (tenant_id, name) SELECT $1, 'bulk' || g FROM generate_series(1, 29) g`, A.Tenant)
	exec(`INSERT INTO ctrlz.endpoints (tenant_id, name, type, resolver_id, profile_id)
	      SELECT $1, 'bulk' || g, 'doh_client', repeat(chr(100 + g), 26), $2 FROM generate_series(1, 19) g`, A.Tenant, A.Profile)
	exec(`INSERT INTO ctrlz.clients (tenant_id, endpoint_id, label, profile_id)
	      SELECT $1, e.id, 'c' || g, $2 FROM ctrlz.endpoints e, generate_series(1, 500) g WHERE e.tenant_id = $1`, A.Tenant, A.Profile)
	exec(`ANALYZE ctrlz.clients`)
	exec(`ANALYZE ctrlz.endpoints`)
	exec(`ANALYZE ctrlz.profiles`)

	s := h.tenantStore()
	var plan string
	counts := map[uuid.UUID]int{}
	if err := s.WithTenant(h.ctx, A.Tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		if err := tx.DB().QueryRow(tx.Context(), `EXPLAIN (ANALYZE, BUFFERS, FORMAT JSON) SELECT profile_id, endpoint_count FROM ctrlz.tenant_profile_counts`).Scan(&plan); err != nil {
			return err
		}
		rows, err := tx.DB().Query(tx.Context(), `SELECT profile_id, endpoint_count FROM ctrlz.tenant_profile_counts`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var id uuid.UUID
			var n int
			if err := rows.Scan(&id, &n); err != nil {
				return err
			}
			counts[id] = n
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	var doc []struct {
		Plan struct {
			Hit  int64 `json:"Shared Hit Blocks"`
			Read int64 `json:"Shared Read Blocks"`
		}
	}
	if err := json.Unmarshal([]byte(plan), &doc); err != nil || len(doc) != 1 {
		t.Fatalf("plan %q: %v", plan, err)
	}
	blocks := doc[0].Plan.Hit + doc[0].Plan.Read
	t.Logf("buffers: %d", blocks)
	if blocks > 3000 {
		t.Errorf("tenant_profile_counts touched %d buffers for 10,000 clients, want a single pass (under 3000)", blocks)
	}
	if len(counts) != 31 {
		t.Fatalf("%d profiles counted, want 31", len(counts))
	}
	if counts[A.Profile] != 20 {
		t.Errorf("the profile every client names counts %d Endpoints, want 20", counts[A.Profile])
	}
	zero := 0
	for id, n := range counts {
		if n == 0 {
			zero++
		}
		if id == A.Profile2 && n != 1 {
			t.Errorf("Profile 2 counts %d, want 1", n)
		}
	}
	if zero != 29 {
		t.Errorf("%d profiles count 0, want the 29 nobody names", zero)
	}
}

// ridCases are the resolver ids of shared/vectors/identity.json (the answers of its parse cases) and of the known
// answer of hash.json, the cases the Go and the SQL hash are compared over.
func ridCases(t *testing.T) []string {
	t.Helper()
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if regexp.MustCompile(`^[a-z2-7]{26}$`).MatchString(s) && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, file := range []string{"identity", "hash"} {
		raw, err := os.ReadFile("../../../shared/vectors/" + file + ".json")
		if err != nil {
			t.Fatal(err)
		}
		var g struct {
			Cases []struct {
				Op     string          `json:"op"`
				Input  string          `json:"input"`
				Expect json.RawMessage `json:"expect"`
			} `json:"cases"`
		}
		if err := json.Unmarshal(raw, &g); err != nil {
			t.Fatal(err)
		}
		for _, c := range g.Cases {
			if c.Op == "rid_hash" {
				add(c.Input)
			}
			var s string
			if json.Unmarshal(c.Expect, &s) == nil {
				for _, f := range strings.Fields(s) {
					if rid, ok := strings.CutPrefix(f, "rid="); ok {
						add(rid)
					}
				}
			}
		}
	}
	if len(out) == 0 {
		t.Fatal("no resolver id in the vectors")
	}
	// The vectors carry one id; the edges of the alphabet and a mixed one show the whole hash is compared.
	for _, extra := range []string{strings.Repeat("a", 26), strings.Repeat("7", 26), "abcdefghijklmnopqrstuvwxyz"[:26], "z7y6x5w4v3u2tsrqponmlkjihg"} {
		add(extra)
	}
	return out
}

// claimCount is the number of rows of a tenant's claims, whatever their state.
func (l *claimLab) claimCount(tenant uuid.UUID) int {
	l.t.Helper()
	return l.h.one(`SELECT count(*) FROM ctrlz.ip_claims WHERE tenant_id = $1`, tenant)
}

// at is the address off places above a network's first address ("203.0.113.16", 5 is "203.0.113.21").
func at(base string, off int) string {
	a := netip.MustParseAddr(base).As4()
	a[3] += byte(off)
	return netip.AddrFrom4(a).String()
}

// appleStale reads apple_profile_stale of one Endpoint through the real store read (the Endpoint columns of the API), as the
// tenant role under that tenant's setting, so the grants and the zone_ca policy of ctrlz_tenant are part of what is tested.
func (h *harness) appleStale(tenant, endpoint uuid.UUID) bool {
	h.t.Helper()
	var stale bool
	s := h.tenantStore()
	if err := s.WithTenant(h.ctx, tenant, store.TxOpts{ReadOnly: true}, func(tx store.Tx) error {
		row, ok, err := tx.EndpointGet(endpoint)
		if err != nil {
			return err
		}
		if !ok {
			h.t.Fatalf("endpoint %s is not visible to its own tenant", endpoint)
		}
		stale = row.AppleStale
		return nil
	}); err != nil {
		h.t.Fatalf("read endpoint: %v", err)
	}
	return stale
}

// TestAppleProfileStaleRoot is the second half of T-248 (P4 3.2 item 6): a profile is also stale when it is older than
// domain_settings.changed_at or older than the insert time (created_at) of the active zone_ca row, and one tenant's own change never marks
// the other tenant's profile. The test sets the rows; no CA is rotated.
func TestAppleProfileStaleRoot(t *testing.T) {
	h := newHarness(t, testpg.Need(t, cluster))
	A, B := h.A, h.B
	gen := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	exec := func(sql string, args ...any) {
		t.Helper()
		if _, err := h.super.Exec(h.ctx, sql, args...); err != nil {
			t.Fatalf("%s: %v", sql, err)
		}
	}
	// Both tenants downloaded a profile at gen, from the values their Endpoint holds now.
	download := func(ep uuid.UUID, at time.Time) {
		exec(`UPDATE ctrlz.endpoints SET apple_profile_generated_at = $2, apple_profile_pair_version = pair_version,
  apple_profile_resolver_id = resolver_id WHERE id = $1`, ep, at)
	}
	setChanged := func(at *time.Time) { exec(`UPDATE ctrlz.domain_settings SET changed_at = $1`, at) }
	exec(`DELETE FROM ctrlz.certificates WHERE kind = 'zone_ca'`)
	// zone inserts a zone CA row that came to exist at created. The hub backdates NotBefore by five minutes (hubpki), so the
	// row carries that skew: a comparison against not_before would miss a profile downloaded inside the window. The chain is the text 'x', which
	// is no certificate: the store reads such a zone CA as a private zone with a broken root, so the root clause applies (the modes themselves are
	// tested through the API, internal/api/flow_trust_test.go, with real certificates).
	zone := func(state string, created time.Time) {
		exec(`INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, source, created_at)
  VALUES ('zone_ca', 'x', $1::timestamptz - interval '5 minutes', $1::timestamptz + interval '3650 days', $2, 'issued', $1::timestamptz)`, created, state)
	}
	at := func(d time.Duration) *time.Time { v := gen.Add(d); return &v }
	want := func(why string, a, b bool) {
		t.Helper()
		if got := h.appleStale(A.Tenant, A.Endpoint); got != a {
			t.Errorf("%s: tenant A stale = %v, want %v", why, got, a)
		}
		if got := h.appleStale(B.Tenant, B.Endpoint); got != b {
			t.Errorf("%s: tenant B stale = %v, want %v", why, got, b)
		}
	}

	// No profile yet: never stale, whatever the domain and the root did.
	setChanged(at(time.Hour))
	zone("active", gen.Add(time.Hour))
	want("no profile downloaded", false, false)
	setChanged(nil)
	exec(`DELETE FROM ctrlz.certificates WHERE kind = 'zone_ca'`)

	download(A.Endpoint, gen)
	download(B.Endpoint, gen)
	want("fresh profile, no domain change, no zone CA row", false, false)

	// The domain. A change before the download and one at the same instant leave it alone (the rule is "older than").
	setChanged(at(-time.Minute))
	want("domain changed before the download", false, false)
	setChanged(at(0))
	want("domain changed at the instant of the download", false, false)
	setChanged(at(time.Second))
	want("domain changed after the download", true, true)

	// A new download after the change makes A current again, and B, which did not download, stays stale: the flag is per profile.
	download(A.Endpoint, gen.Add(time.Minute))
	want("A downloaded again after the domain change", false, true)
	setChanged(nil)
	want("domain change cleared (NULL)", false, false)
	download(A.Endpoint, gen)

	// The private root: only the active row counts, the largest not_before of the active ones.
	zone("active", gen.Add(-24*time.Hour))
	want("active zone CA older than the download", false, false)
	zone("retired", gen.Add(48*time.Hour))
	zone("pending", gen.Add(48*time.Hour))
	want("a retired or pending zone CA newer than the download is no root change", false, false)
	zone("active", gen.Add(time.Hour))
	want("active zone CA issued after the download", true, true)
	exec(`UPDATE ctrlz.certificates SET state = 'retired' WHERE kind = 'zone_ca' AND created_at = $1`, gen.Add(time.Hour))
	want("the newer zone CA retired again", false, false)
	exec(`DELETE FROM ctrlz.certificates WHERE kind = 'zone_ca'`)
	zone("active", gen)
	want("active zone CA inserted at the instant of the download", false, false)
	// The skew window: inserted after the download, but its not_before (created minus five minutes) is before it.
	exec(`DELETE FROM ctrlz.certificates WHERE kind = 'zone_ca'`)
	zone("active", gen.Add(10*time.Second))
	want("active zone CA inserted ten seconds after the download, its not_before backdated before it", true, true)
	exec(`DELETE FROM ctrlz.certificates WHERE kind = 'zone_ca'`)
	zone("active", gen)
	// A row of another kind with a later not_before is no root.
	exec(`INSERT INTO ctrlz.certificates (kind, chain_pem, not_before, not_after, state, source, created_at)
  VALUES ('node_ca', 'x', $1::timestamptz, $1::timestamptz + interval '3650 days', 'active', 'issued', $1::timestamptz)`, gen.Add(time.Hour))
	want("a node CA issued after the download", false, false)

	// Two tenants: one tenant's own edits mark its own profile alone. The global times are quiet here.
	exec(`UPDATE ctrlz.endpoints SET pair_version = pair_version + 1 WHERE id = $1`, A.Endpoint)
	want("A's pair changed", true, false)
	download(A.Endpoint, gen)
	want("A downloaded after its pair change", false, false)
	if err := h.tenantExec(A.Tenant, `UPDATE ctrlz.endpoints SET resolver_id = $2 WHERE id = $1`, A.Endpoint, strings.Repeat("c", 26)); err != nil {
		t.Fatal(err)
	}
	want("A's resolver id changed", true, false)
	download(A.Endpoint, gen)
	// A tenant that writes to the other's Endpoint changes nothing, so B's profile stays as it was.
	if err := h.tenantExec(B.Tenant, `UPDATE ctrlz.endpoints SET resolver_id = $2 WHERE id = $1`, A.Endpoint, strings.Repeat("d", 26)); err != nil {
		t.Fatal(err)
	}
	want("B's statement against A's Endpoint", false, false)
	exec(`UPDATE ctrlz.endpoints SET pair_version = pair_version + 1 WHERE id = $1`, B.Endpoint)
	want("B's pair changed", false, true)
}

package store_test

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/testpg"
)

// VL-r1-2: DomainApplyLoad runs as ctrlz_domain_apply against the migrated schema, because the filter that decides which wildcard
// rows the apply step sees, and whether a key leaves the database with them, lives in the statement and not in the grants.
// The fake source of the domainapply tests bypasses it, so dropping `state = 'active'`, `source = 'uploaded'` or the sealed-key
// test from qDomainApplyCerts would leave a retired wildcard's zone in CTRLZ_VERIFY_ORIGIN and fail nothing there.
func TestDomainApplyLoadReadsOnlyTheActiveUploadedWildcardsAndNeverTheirKey(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	apply := db.Store(ctx, t, store.RoleDomainApply)

	// The chain text names the row, so the answer says which rows came back.
	for _, r := range []struct {
		pem, kind, state, source string
		key                      []byte
	}{
		{"wildcard-active", "wildcard", "active", "uploaded", []byte{1}},
		{"wildcard-retired", "wildcard", "retired", "uploaded", []byte{1}},
		{"wildcard-issued", "wildcard", "active", "issued", []byte{1}},
		{"wildcard-keyless", "wildcard", "active", "uploaded", nil},
		{"panel-active", "panel", "active", "uploaded", []byte{2}},
		{"panel-retired", "panel", "retired", "uploaded", []byte{2}},
	} {
		if err := db.Exec(ctx, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, source, names, issue_slot)
			VALUES ($1, $2, $3, now() - interval '1 day', now() + interval '60 days', $4, $5, '{}', CASE WHEN $5::text = 'issued' THEN 1 END)`, r.kind, r.pem, r.key, r.state, r.source); err != nil {
			t.Fatal(err)
		}
	}
	_, certs, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, c := range certs {
		got = append(got, c.ChainPEM)
		switch c.Kind {
		case "wildcard":
			if c.SealedKey != nil {
				t.Errorf("%s: the sealed key of a wildcard reached the apply step", c.ChainPEM)
			}
		case "panel":
			if len(c.SealedKey) == 0 {
				t.Errorf("%s: the panel certificate must come with its key, the apply step writes it to a file", c.ChainPEM)
			}
		}
	}
	sort.Strings(got)
	if want := []string{"panel-active", "wildcard-active"}; len(got) != 2 || got[0] != want[0] || got[1] != want[1] {
		t.Errorf("the apply step read %v, want %v", got, want)
	}
}

// p6-ops 5.6: `domain-apply --certs-commit` moves the two certificate columns and nothing else, and only while the requested
// columns are still those the plan was made from. The fake source of the domainapply tests cannot tell a statement that also
// moves applied_at or a host from one that does not, nor one that overwrites a domain change that landed in between.
func TestDomainApplyCommitCertsMovesOnlyTheCertificateColumns(t *testing.T) {
	c := testpg.Need(t, cluster)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	db := c.NewDB(ctx, t)
	apply := db.Store(ctx, t, store.RoleDomainApply)

	super, err := db.Super(ctx)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = super.Close(context.Background()) })
	var panelID, adminID, otherID uuid.UUID
	for kind, dst := range map[string]*uuid.UUID{"panel": &panelID, "admin": &adminID, "wildcard": &otherID} {
		if err := super.QueryRow(ctx, `INSERT INTO ctrlz.certificates (kind, chain_pem, wrapped_key_ct, not_before, not_after, state, source, names)
			VALUES ($1, 'x', '\x01', now() - interval '1 day', now() + interval '60 days', 'active', 'uploaded', '{}') RETURNING id`, kind).Scan(dst); err != nil {
			t.Fatal(err)
		}
	}
	if err := db.Exec(ctx, `UPDATE ctrlz.domain_settings SET dns_zone = 'dns.example.ir', panel_host = 'panel.example.ir', admin_host = 'admin.example.ir',
		applied_panel_host = 'panel.example.ir', applied_admin_host = 'admin.example.ir', applied_at = now() - interval '3 days'`); err != nil {
		t.Fatal(err)
	}
	seen, _, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	before := seen.AppliedAt

	if err := apply.DomainApplyCommitCerts(ctx, store.DomainApplyCertsCommitIn{Seen: seen, PanelCert: &panelID, AdminCert: &adminID}); err != nil {
		t.Fatal(err)
	}
	after, _, err := apply.DomainApplyLoad(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if after.AppliedPanelCertID == nil || *after.AppliedPanelCertID != panelID || after.AppliedAdminCertID == nil || *after.AppliedAdminCertID != adminID {
		t.Fatalf("applied ids: %v %v", after.AppliedPanelCertID, after.AppliedAdminCertID)
	}
	if after.AppliedPanelHost != "panel.example.ir" || after.AppliedAdminHost != "admin.example.ir" || before == nil || after.AppliedAt == nil || !after.AppliedAt.Equal(*before) {
		t.Fatalf("a hosts column or applied_at moved with the certificates: %+v (applied_at was %v)", after, before)
	}

	// A host with no certificate is recorded as NULL.
	if err := apply.DomainApplyCommitCerts(ctx, store.DomainApplyCertsCommitIn{Seen: after, PanelCert: &panelID}); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := apply.DomainApplyLoad(ctx); got.AppliedAdminCertID != nil || got.AppliedPanelCertID == nil {
		t.Fatalf("ids after a host dropped to the private CA: %v %v", got.AppliedPanelCertID, got.AppliedAdminCertID)
	}

	// A domain change that landed after the plan was made is not overwritten: nothing matches, and the answer says so.
	if err := db.Exec(ctx, `UPDATE ctrlz.domain_settings SET panel_host = 'moved.example.ir'`); err != nil {
		t.Fatal(err)
	}
	err = apply.DomainApplyCommitCerts(ctx, store.DomainApplyCertsCommitIn{Seen: after, PanelCert: &otherID, AdminCert: &adminID})
	if !errors.Is(err, store.ErrDomainChanged) {
		t.Fatalf("a commit over a moved domain: %v, want ErrDomainChanged", err)
	}
	if got, _, _ := apply.DomainApplyLoad(ctx); got.AppliedPanelCertID == nil || *got.AppliedPanelCertID != panelID {
		t.Fatal("the refused commit still moved a column")
	}
}

package importer

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func ov(target, key, op string, v any) store.CatalogOverride {
	b, _ := json.Marshal(v)
	return store.CatalogOverride{Target: target, Key: key, Op: op, Value: b}
}

// A malformed override must not stop the build: it is skipped and counted, and the rest of the admin's changes still apply.
func TestReadOverridesSkipsWhatItCannotRead(t *testing.T) {
	good := ov("service", "youtube", "set", map[string]any{"risk": true})
	bad := store.CatalogOverride{Target: "service", Key: "x", Op: "set", Value: []byte(`{"risk": "yes please"`)}
	set := readOverrides([]store.CatalogOverride{bad, good}, nil)
	if v, ok := set.set["youtube"]; !ok || v.Risk == nil || !*v.Risk {
		t.Errorf("the good override was lost: %+v", set.set)
	}
	if _, ok := set.set["x"]; ok {
		t.Errorf("the unreadable override was applied")
	}
	if len(set.issues) != 1 {
		t.Errorf("issues = %v, want the one unreadable row counted", set.issues)
	}
}

// The digest is part of the inputs, so changing an override must change it and the order of the rows must not.
func TestOverrideDigestFollowsTheContentOnly(t *testing.T) {
	a := ov("service", "a", "set", map[string]any{"risk": true})
	b := ov("service", "b", "set", map[string]any{"risk": false})
	d1 := readOverrides([]store.CatalogOverride{a, b}, nil).digest
	d2 := readOverrides([]store.CatalogOverride{b, a}, nil).digest
	if !bytes.Equal(d1, d2) {
		t.Errorf("the digest depends on the order of the rows")
	}
	c := ov("service", "b", "set", map[string]any{"risk": true})
	if d3 := readOverrides([]store.CatalogOverride{a, c}, nil).digest; bytes.Equal(d3, d1) {
		t.Errorf("a changed override left the digest as it was, so no build would follow it")
	}
}

// The routes write an admin service without a wire id, and a service_domain key as `slug/pattern` (INT19-r1-1, r1-2). The build must read exactly that.
func TestReadOverridesReadsWhatTheRoutesWrite(t *testing.T) {
	svc := func(slug string, at time.Time) store.CatalogOverride {
		o := ov("service", slug, "add", map[string]any{"category": "video", "name_en": "X", "name_fa": "x", "iranian": false})
		o.CreatedAt = at
		return o
	}
	t0 := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	rows := []store.CatalogOverride{
		svc("zeta", t0), svc("alpha", t0.Add(time.Hour)), svc("built", t0.Add(2*time.Hour)),
		ov("service_domain", "zeta/z.example.test", "add", map[string]any{"kind": "full"}),
		ov("service_domain", "netflix/old.example.test", "remove", nil),
		ov("service_domain", "netflix/new.example.test", "add", map[string]any{"kind": "domain"}),
	}
	o := readOverrides(rows, map[string]uint32{"built": check.FirstAdminID + 4, "base-one": 12})
	if len(o.issues) != 0 {
		t.Fatalf("issues: %v", o.issues)
	}
	got := map[string]uint32{}
	for _, s := range o.build.Services {
		got[s.Slug] = s.WireID
		if s.Slug == "zeta" && (len(s.Domains) != 1 || s.Domains[0].Pattern != "z.example.test" || s.Domains[0].Kind != check.KindFull) {
			t.Errorf("zeta domains: %+v", s.Domains)
		}
	}
	// built keeps its id; the new ones follow the highest id in use, in the order they were created, not in the order of their slugs.
	want := map[string]uint32{"built": check.FirstAdminID + 4, "zeta": check.FirstAdminID + 5, "alpha": check.FirstAdminID + 6}
	if len(got) != len(want) {
		t.Fatalf("ids = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("id of %s = %d, want %d", k, got[k], v)
		}
	}
	if d := o.build.DomainAdd["netflix"]; len(d) != 1 || d[0].Pattern != "new.example.test" {
		t.Errorf("domain add: %+v", o.build.DomainAdd)
	}
	if d := o.build.DomainRemove["netflix"]; len(d) != 1 || d[0] != "old.example.test" {
		t.Errorf("domain remove: %+v", o.build.DomainRemove)
	}
	// The same rows with nothing recorded give the same ids on every run, so a rebuild before the first release does not move them.
	a, b := readOverrides(rows, nil), readOverrides(slices.Clone(rows), nil)
	if !slices.EqualFunc(a.build.Services, b.build.Services, func(x, y check.Service) bool { return x.Slug == y.Slug && x.WireID == y.WireID }) {
		t.Errorf("ids are not deterministic")
	}
}

// The counts the worker stores carry the leaves number under the key the admin page reads (INT19-r1-3, in the admin's own test too).
func TestCountsKeepTheLeavesKey(t *testing.T) {
	n := int64(9)
	raw, err := json.Marshal(counts{Entries: 3, Leaves: &n})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"leaves":9`)) {
		t.Errorf("counts JSON = %s", raw)
	}
}

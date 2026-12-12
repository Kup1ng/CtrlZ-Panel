package importer

import (
	"bytes"
	"encoding/json"
	"testing"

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
	set := readOverrides([]store.CatalogOverride{bad, good})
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
	d1 := readOverrides([]store.CatalogOverride{a, b}).digest
	d2 := readOverrides([]store.CatalogOverride{b, a}).digest
	if !bytes.Equal(d1, d2) {
		t.Errorf("the digest depends on the order of the rows")
	}
	c := ov("service", "b", "set", map[string]any{"risk": true})
	if d3 := readOverrides([]store.CatalogOverride{a, c}).digest; bytes.Equal(d3, d1) {
		t.Errorf("a changed override left the digest as it was, so no build would follow it")
	}
}

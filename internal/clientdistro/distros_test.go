package clientdistro

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

//go:embed distros.json
var distrosJSON []byte

// distro is one row of distros.json.
type distro struct {
	ID     string `json:"id"`
	Family string `json:"family"`
	Image  string `json:"image"`
	Tag    string `json:"tag"`
	Init   string `json:"init"`
	Resolv string `json:"resolv"`
	Bundle string `json:"bundle"`
	// NoDnscrypt is the reason a release has no dnscrypt-proxy package at all; empty where it has one.
	NoDnscrypt string `json:"no_dnscrypt"`
	// DohFloorSkip is the reason a release's dnscrypt-proxy is older than the 2.1 that DoH needs (the script refuses --doh with
	// "too old"); empty where the package is 2.1 or newer. Like NoDnscrypt it is checked against the machine in both
	// directions, so a package that moved above or below the floor fails the run instead of turning the DoH cells into a refusal.
	DohFloorSkip string `json:"doh_floor_skip"`
}

func loadDistros(t testing.TB) []distro {
	t.Helper()
	var doc struct {
		Distros []distro `json:"distros"`
	}
	if err := json.Unmarshal(distrosJSON, &doc); err != nil {
		t.Fatalf("distros.json: %v", err)
	}
	return doc.Distros
}

func distroByID(t testing.TB, id string) distro {
	t.Helper()
	for _, d := range loadDistros(t) {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("CTRLZ_DISTRO_ID %q is not a distribution of distros.json", id)
	return distro{}
}

var pinnedRef = regexp.MustCompile(`^([a-z0-9][a-z0-9._/-]*):([A-Za-z0-9._-]+)@sha256:[0-9a-f]{64}$`)

// checkImage says whether ref is the pinned image of the row: tag and digest, and the row's own name and tag, so the digest of
// one distribution cannot be paired with the id of another.
func checkImage(d distro, ref string) error {
	m := pinnedRef.FindStringSubmatch(ref)
	if m == nil {
		return fmt.Errorf("CTRLZ_DISTRO_IMAGE must be %s:%s@sha256:<digest>: the job pulls an image pinned by digest", d.Image, d.Tag)
	}
	if m[1] != d.Image || m[2] != d.Tag {
		return fmt.Errorf("CTRLZ_DISTRO_IMAGE is %s:%s, the row %s needs %s:%s", m[1], m[2], d.ID, d.Image, d.Tag)
	}
	return nil
}

// imageFor is the image the job pulled for this distribution.
func imageFor(t testing.TB, d distro) string {
	t.Helper()
	ref := os.Getenv("CTRLZ_DISTRO_IMAGE")
	if err := checkImage(d, ref); err != nil {
		t.Fatal(err)
	}
	return ref
}

// repoRoot is the directory of go.mod.
func repoRoot(t testing.TB) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found")
		}
		dir = parent
	}
}

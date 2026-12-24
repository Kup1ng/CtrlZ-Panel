package geoip

import (
	"crypto/sha256"
	"encoding/hex"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/maxmind/mmdbwriter"
	"github.com/maxmind/mmdbwriter/mmdbtype"
)

// Fixtures are built in memory by mmdbwriter, so the repository carries no binary file and a
// hostile variant is one changed field.

type netRec struct {
	cidr string
	rec  mmdbtype.DataType
}

type dbSpec struct {
	typ       string // DatabaseType
	ipVersion int
	epoch     int64
	nets      []netRec
}

func (s dbSpec) bytes(t *testing.T) []byte {
	t.Helper()
	if s.ipVersion == 0 {
		s.ipVersion = 6
	}
	if s.epoch == 0 {
		s.epoch = time.Now().Add(-48 * time.Hour).Unix()
	}
	w, err := mmdbwriter.New(mmdbwriter.Options{
		DatabaseType: s.typ,
		IPVersion:    s.ipVersion,
		RecordSize:   24,
		BuildEpoch:   s.epoch,
		Description:  map[string]string{"en": "test fixture"},
		Languages:    []string{"en"},
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range s.nets {
		_, ipn, err := net.ParseCIDR(n.cidr)
		if err != nil {
			t.Fatal(err)
		}
		if err := w.Insert(ipn, n.rec); err != nil {
			t.Fatal(err)
		}
	}
	var buf sink
	if _, err := w.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	return buf
}

type sink []byte

func (s *sink) Write(p []byte) (int, error) { *s = append(*s, p...); return len(p), nil }

// put writes the bytes as <kind>-<sha256>.mmdb in dir and returns the hash.
func put(t *testing.T, dir string, k Kind, b []byte) string {
	t.Helper()
	sum := sha256.Sum256(b)
	h := hex.EncodeToString(sum[:])
	if err := os.WriteFile(filepath.Join(dir, FileName(k, h)), b, 0o644); err != nil {
		t.Fatal(err)
	}
	return h
}

func cityRec(city, country string) mmdbtype.DataType {
	return mmdbtype.Map{
		"city":    mmdbtype.Map{"names": mmdbtype.Map{"en": mmdbtype.String(city)}},
		"country": mmdbtype.Map{"iso_code": mmdbtype.String(country)},
	}
}

func countryRec(code string) mmdbtype.DataType {
	return mmdbtype.Map{
		"country": mmdbtype.Map{"iso_code": mmdbtype.String(code), "names": mmdbtype.Map{"en": mmdbtype.String("Somewhere")}},
	}
}

func asnRec(n uint32, org string) mmdbtype.DataType {
	return mmdbtype.Map{
		"autonomous_system_number":       mmdbtype.Uint32(n),
		"autonomous_system_organization": mmdbtype.String(org),
	}
}

// goodSet writes one valid file of each kind and active.json, and returns the three hashes.
func goodSet(t *testing.T, dir string) Active {
	t.Helper()
	a := Active{
		City:    put(t, dir, KindCity, dbSpec{typ: "DBIP-City-Lite", nets: []netRec{{"8.8.8.0/24", cityRec("Mountain View", "US")}, {"2a00:1450::/32", cityRec("Dublin", "IE")}}}.bytes(t)),
		Country: put(t, dir, KindCountry, dbSpec{typ: "DBIP-Country-Lite", nets: []netRec{{"8.8.8.0/24", countryRec("US")}, {"91.99.0.0/16", countryRec("IR")}}}.bytes(t)),
		ASN:     put(t, dir, KindASN, dbSpec{typ: "DBIP-ASN-Lite", nets: []netRec{{"8.8.8.0/24", asnRec(15169, "Google LLC")}}}.bytes(t)),
	}
	writeActive(t, dir, a)
	return a
}

func writeActive(t *testing.T, dir string, a Active) {
	t.Helper()
	b, err := a.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, ActiveFile), b, 0o644); err != nil {
		t.Fatal(err)
	}
}

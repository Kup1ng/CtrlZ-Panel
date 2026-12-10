package geoip

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
)

// ActiveFile is the name of the file that says which three mmdb files are in use (3.3).
const ActiveFile = "active.json"

// maxActiveSize is the cap on active.json by fstat (3.3: at most 1 KiB).
const maxActiveSize = 1 << 10

// Active is active.json: three SHA-256 hashes, City, Country and ASN, and nothing else. The
// importer writes it after one transaction on geoip_versions made the three files active together
// (10.1), so a reader never sees a City file of one month beside an ASN file of another for longer
// than the interval between two reads.
type Active struct {
	City    string `json:"city"`
	Country string `json:"country"`
	ASN     string `json:"asn"`
}

// Hash returns the hash of a kind.
func (a Active) Hash(k Kind) string {
	switch k {
	case KindCity:
		return a.City
	case KindCountry:
		return a.Country
	case KindASN:
		return a.ASN
	}
	return ""
}

// Valid reports whether all three are 64 lowercase hex digits.
func (a Active) Valid() bool {
	return hashRE.MatchString(a.City) && hashRE.MatchString(a.Country) && hashRE.MatchString(a.ASN)
}

// Marshal is the bytes the importer writes (temporary name, sync, rename, 3.3).
func (a Active) Marshal() ([]byte, error) {
	if !a.Valid() {
		return nil, errors.New("geoip: active.json needs three SHA-256 hashes")
	}
	return json.Marshal(a)
}

// ParseActive reads active.json bytes: no unknown key, no second value, three valid hashes.
func ParseActive(b []byte) (Active, error) {
	var a Active
	if len(b) > maxActiveSize {
		return Active{}, errors.New("geoip: active.json is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&a); err != nil {
		return Active{}, errors.New("geoip: active.json does not parse")
	}
	if dec.Decode(&json.RawMessage{}) != io.EOF || !a.Valid() {
		return Active{}, errors.New("geoip: active.json is not three hashes")
	}
	return a, nil
}

// ReadActive reads active.json below root.
func ReadActive(root *os.Root) (Active, error) {
	b, err := readSmall(root, ActiveFile, maxActiveSize)
	if err != nil {
		return Active{}, err
	}
	return ParseActive(b)
}

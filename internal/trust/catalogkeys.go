package trust

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"path/filepath"
	"sort"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// CatalogKeys is /etc/ctrlz/trust/catalog-keys.json, the closed list that decides who signed a data bundle (CAT 13,
// p6-ops 3.3): Panel is every key id this host ever had as catalog_key, Offline the ids of the installed root's catalog
// grant that are not in Panel. The importer refuses, for a data kind, a key id in neither. Ids are lower-case hex.
type CatalogKeys struct {
	Panel   []string `json:"panel"`
	Offline []string `json:"offline"`
}

// ReadCatalogKeys reads the file of dir. A missing file is the empty list, which is what a host that has not
// run `install` yet has; a file that does not parse is an error and never an empty list, since an empty list would
// turn every data bundle into a `signature` refusal without saying why.
func ReadCatalogKeys(dir string) (CatalogKeys, error) {
	b, err := readCapped(filepath.Join(dir, CatalogKeysFile), 64<<10)
	if err != nil {
		if isNotExist(err) {
			return CatalogKeys{}, nil
		}
		return CatalogKeys{}, err
	}
	var c CatalogKeys
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return CatalogKeys{}, errors.New("trust: catalog-keys.json does not decode")
	}
	for _, id := range append(append([]string(nil), c.Panel...), c.Offline...) {
		if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 || hex.EncodeToString(raw) != id {
			return CatalogKeys{}, errors.New("trust: catalog-keys.json holds an id that is not 32 lower-case hex characters")
		}
	}
	return c, nil
}

// Marshal is the file's bytes: sorted, with no duplicate, so the same lists are the same file.
func (c CatalogKeys) Marshal() ([]byte, error) {
	c.Panel, c.Offline = uniqSorted(c.Panel), uniqSorted(c.Offline)
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return nil, err
	}
	return append(b, '\n'), nil
}

// WithPanelKey adds the id of a catalog_key this host has now. The old ones stay: a bundle the panel signed with an
// earlier key is still the panel's (p6-ops 4.2, `keys --new catalog`).
func (c CatalogKeys) WithPanelKey(idHex string) CatalogKeys {
	return CatalogKeys{Panel: uniqSorted(append(append([]string(nil), c.Panel...), idHex)), Offline: uniqSorted(c.Offline)}
}

// ForRoot recomputes Offline from the catalog grant of r: the ids that are not the panel's. Panel is kept as it is.
func (c CatalogKeys) ForRoot(r *signv1.Root) CatalogKeys {
	panel := map[string]bool{}
	for _, id := range c.Panel {
		panel[id] = true
	}
	var off []string
	for _, g := range r.GetRoles() {
		if g.Role != signv1.Role_ROLE_CATALOG {
			continue
		}
		for _, id := range g.KeyIds {
			if h := hex.EncodeToString(id); !panel[h] {
				off = append(off, h)
			}
		}
	}
	return CatalogKeys{Panel: uniqSorted(c.Panel), Offline: uniqSorted(off)}
}

// WriteCatalogKeys writes the file by temp file and rename.
func WriteCatalogKeys(dir string, c CatalogKeys) error {
	b, err := c.Marshal()
	if err != nil {
		return err
	}
	return writeAtomic(dir, CatalogKeysFile, b, 0o644)
}

func uniqSorted(in []string) []string {
	out := append([]string{}, in...)
	sort.Strings(out)
	w := 0
	for i, s := range out {
		if i == 0 || s != out[i-1] {
			out[w] = s
			w++
		}
	}
	return out[:w]
}

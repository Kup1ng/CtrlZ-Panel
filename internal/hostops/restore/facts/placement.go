package facts

import (
	"fmt"
	"io/fs"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	catalogfixtures "github.com/Kup1ng/CtrlZ-Panel/migrations/catalog"
)

// Placement is migrations/catalog/restore.yaml (p7-admin-ops 13.2 X8): the place of every column of every table after a restore. It lives in
// this package because the facts are what most columns are placed by, and because the container test of the catalog and the unit test here
// read the one parse.
type Placement struct {
	// Rows are the rows of the 9.7 table that an `ended` column may name, with what each does.
	Rows   map[string]string `yaml:"rows"`
	Tables map[string]struct {
		Why     string            `yaml:"why"`
		Columns map[string]string `yaml:"columns"`
	} `yaml:"tables"`
}

// LoadPlacement reads the embedded restore.yaml.
func LoadPlacement() (*Placement, error) {
	b, err := fs.ReadFile(catalogfixtures.FS, "restore.yaml")
	if err != nil {
		return nil, err
	}
	var p Placement
	if err := yaml.Unmarshal(b, &p); err != nil {
		return nil, fmt.Errorf("restore.yaml: %w", err)
	}
	return &p, nil
}

// MayNotBePoint is the part of 13.2 X8 that a name can say: a credential, an identity, the address of a machine, a hold, a revocation, a
// certificate in force, and an access or privacy switch carry what the facts or an ended row bring back, never the restored moment's own
// value. It is a list of column names and not a judgement, so a column that is none of these by name but is one by meaning is for the
// reviewer of the migration that adds it to place; the test only closes the ones the schema already has.
var mayNotBePoint = regexp.MustCompile(`(^|_)(password|secret|totp|passkey|public_key|claim_link)|_ct$|token_hash|resolver_id|cert_serial|admin_hold|dns_hold|revoked_at|admin_state|proxy_blocked|require_authorized_ips|authorize_secure_dns|authorize_ddns|expose_ip|analytics_level|legacy_dns|(bind|advertised)_ip|code_hash`)

// PointRefused says whether a column of this name may not be placed as `point`.
func PointRefused(column string) bool { return mayNotBePoint.MatchString(column) }

// Class is one placement split into its kind and its reference: `fact:users` is ("fact", "users"), `point` is ("point", "").
func Class(s string) (kind, ref string) {
	k, r, _ := strings.Cut(s, ":")
	return k, r
}

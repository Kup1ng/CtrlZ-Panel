package admincli

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// `ctrlz-admin bundles` and `ctrlz-admin acme` (p6-ops 9.3 steps 6, 9.7 and 5.2). Both only read. They exist so the host tool, which has no
// database connection of its own, can read the rows it has to wait for through the admin container (`host-compose.sh admin ...`): install
// step 6 polls `bundles --json` until the worker has taken an imported file, and `keys --new acme` reads `acme --json` for the account state.
// Neither prints a key, a sealed column or a hash of a credential.

// bundleKinds are the eleven kinds of the `bundles` table (migration 0117, bundles_kind_check). A function and not a variable: a list
// at package level is state any code could change.
func bundleKinds() []string {
	return []string{"filters", "geoip", "services", "xray", "images", "node", "unbound", "dnsroot", "certs", "os_debs", "panel"}
}

// bundlesPerKind bounds what one kind lists: the retention of 6.2 keeps a handful of versions, so this is a ceiling and not a page.
const bundlesPerKind = 50

// bundleRow is a row as `--json` prints it. kind, version, state and error_code are what install step 6 reads; the field names are a
// contract with it (hostops.BundleRow).
type bundleRow struct {
	Kind        string     `json:"kind"`
	Version     int64      `json:"version"`
	State       string     `json:"state"`
	ErrorCode   string     `json:"error_code"`
	Tag         string     `json:"tag,omitempty"`
	Origin      string     `json:"origin,omitempty"`
	Signer      string     `json:"signer,omitempty"`
	SizeBytes   *int64     `json:"size_bytes,omitempty"`
	SHA256      string     `json:"sha256"`
	BuiltAt     *time.Time `json:"built_at,omitempty"`
	ExpiresAt   *time.Time `json:"expires_at,omitempty"`
	ActivatedAt *time.Time `json:"activated_at,omitempty"`
	CreatedAt   time.Time  `json:"created_at"`
}

func runBundles(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "bundles")
	var asJSON bool
	var kind string
	fs.BoolVar(&asJSON, "json", false, "print JSON")
	fs.StringVar(&kind, "kind", "", "list one kind")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("bundles takes no argument but --json and --kind K")
	}
	kinds := bundleKinds()
	if kind != "" {
		known := false
		for _, k := range bundleKinds() {
			known = known || k == kind
		}
		if !known {
			return usageErr("bundles --kind: not a kind of bundle")
		}
		kinds = []string{kind}
	}
	var rows []bundleRow
	err = withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
			for _, k := range kinds {
				bs, err := g.BundlesOfKind(k, bundlesPerKind)
				if err != nil {
					return err
				}
				for _, b := range bs {
					rows = append(rows, bundleRow{Kind: b.Kind, Version: b.Version, State: b.State, ErrorCode: b.ErrorCode, Tag: b.Tag, Origin: b.Origin,
						Signer: b.Signer, SizeBytes: b.SizeBytes, SHA256: hex.EncodeToString(b.SHA256), BuiltAt: b.BuiltAt, ExpiresAt: b.ExpiresAt,
						ActivatedAt: b.ActivatedAt, CreatedAt: b.CreatedAt})
				}
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	if asJSON {
		if rows == nil {
			rows = []bundleRow{} // an empty list is `[]`, which install step 6 reads as "nothing held", and never `null`
		}
		return json.NewEncoder(env.Stdout).Encode(rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(env.Stdout, "no bundle is held")
		return nil
	}
	for _, r := range rows {
		line := fmt.Sprintf("%-9s %-18d %-9s", r.Kind, r.Version, r.State)
		if r.ErrorCode != "" {
			line += " " + r.ErrorCode
		}
		fmt.Fprintln(env.Stdout, line)
	}
	return nil
}

// acmeRow is an ACME account as `--json` prints it: the state of the three CAs and the facts an operator needs to accept the terms or
// understand a lost account. The sealed key and the EAB HMAC are not read at all (the admin role has no grant on them), and the EAB key id
// is shown only as present or not.
type acmeRow struct {
	CA                    string     `json:"ca"`
	State                 string     `json:"state"`
	KidURL                string     `json:"kid_url,omitempty"`
	HasEAB                bool       `json:"has_eab"`
	TermsURL              string     `json:"terms_url,omitempty"`
	AcceptedTermsURL      string     `json:"accepted_terms_url,omitempty"`
	AcceptedAt            *time.Time `json:"accepted_at,omitempty"`
	DeactivateRequestedAt *time.Time `json:"deactivate_requested_at,omitempty"`
	ErrorCode             string     `json:"error_code,omitempty"`
}

func runACME(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "acme")
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "print JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("acme takes no argument but --json")
	}
	var rows []acmeRow
	err = withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
			as, err := g.AcmeAccountsAdmin()
			if err != nil {
				return err
			}
			for _, a := range as {
				rows = append(rows, acmeRow{CA: a.CA, State: a.State, KidURL: a.KidURL, HasEAB: a.EABKid != "", TermsURL: a.TermsURL,
					AcceptedTermsURL: a.AcceptedTermsURL, AcceptedAt: a.AcceptedAt, DeactivateRequestedAt: a.DeactivateRequestedAt, ErrorCode: a.ErrorCode})
			}
			return nil
		})
	})
	if err != nil {
		return err
	}
	if asJSON {
		if rows == nil {
			rows = []acmeRow{}
		}
		return json.NewEncoder(env.Stdout).Encode(rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(env.Stdout, "no ACME account exists")
		return nil
	}
	for _, r := range rows {
		line := fmt.Sprintf("%-14s %-12s", r.CA, r.State)
		if r.DeactivateRequestedAt != nil {
			line += " deactivation requested"
		}
		if r.ErrorCode != "" {
			line += " " + r.ErrorCode
		}
		fmt.Fprintln(env.Stdout, line)
	}
	return nil
}

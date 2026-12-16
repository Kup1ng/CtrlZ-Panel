package admincli

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// `ctrlz-admin trust` (p7-admin-ops 10.6): the root version each node reported, read only. The host tool, which has no database
// connection, asks it through the admin container (`host-compose.sh admin trust --json`) before `ctrlz rotate policy --cutover`
// lets the hub sign with a new policy key: a node whose root does not name that key would refuse every head. It prints no key, no
// address and no certificate: a node's id, its name, its status and one number.

// nodesPerPage is the page of the read; D25 allows four nodes, so one page is the whole list, and the loop is the contract of
// NodesPage kept all the same.
const nodesPerPage = 16

func runTrust(ctx context.Context, env Env, args []string) error {
	fs := newFlags(env, "trust")
	var asJSON bool
	fs.BoolVar(&asJSON, "json", false, "print JSON")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("trust takes no argument but --json")
	}
	var rows []trust.NodeRoot
	err = withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
			after := uuid.Nil
			for {
				page, err := g.NodesPage(after, nodesPerPage)
				if err != nil {
					return err
				}
				for _, n := range page {
					rows = append(rows, trust.NodeRoot{NodeID: n.ID.String(), Name: n.Name, Status: n.Status, RootVersion: trust.ReportedRootVersion(n.VersionInfo)})
				}
				if len(page) < nodesPerPage {
					return nil
				}
				after = page[len(page)-1].ID
			}
		})
	})
	if err != nil {
		return err
	}
	if asJSON {
		if rows == nil {
			rows = []trust.NodeRoot{} // `[]`, a list with no node, and never `null`, which the host tool refuses as no answer
		}
		return json.NewEncoder(env.Stdout).Encode(rows)
	}
	if len(rows) == 0 {
		fmt.Fprintln(env.Stdout, "no node")
		return nil
	}
	for _, r := range rows {
		have := "not reported"
		if r.RootVersion != nil {
			have = fmt.Sprintf("%d", *r.RootVersion)
		}
		// %q: the name is text an admin typed.
		fmt.Fprintf(env.Stdout, "%q %-9s root version %s\n", r.Name, r.Status, have)
	}
	return nil
}

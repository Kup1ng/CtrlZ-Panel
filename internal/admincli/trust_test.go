package admincli_test

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// `ctrlz-admin trust --json` is the contract with `ctrlz-host rotate policy` (trust.NodeRoot): the host tool signs with a new policy
// key only when every node that is not revoked has reported the root that names it, so the rows must carry the status and exactly
// the number the node reported, and a number a node made up must read as no report.
func TestTrustListsEachNodeWithTheRootVersionItReported(t *testing.T) {
	r := newRig(t)
	r.env.Exec(r.t, `TRUNCATE ctrlz.nodes CASCADE`)
	if code := r.run("trust", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	// No node is `[]` and never `null`: the host tool refuses `null` as no answer, so a failed read cannot pass as an empty panel.
	if got := strings.TrimSpace(r.out.String()); got != "[]" {
		t.Fatalf("no node printed %q, want []", got)
	}
	r.env.Exec(r.t, `INSERT INTO ctrlz.nodes (slot, name, status, dns_advertised_ip, version_info) VALUES
	  (1, 'reports-3', 'active', '192.0.2.1', '{"root_version": 3, "bundles": []}'),
	  (2, 'silent', 'pending', '192.0.2.2', '{}'),
	  (3, 'revoked-old', 'revoked', '192.0.2.3', '{"root_version": 1}'),
	  (4, 'lies', 'active', '192.0.2.4', '{"root_version": 99999999999999999999}')`)
	if code := r.run("trust", "--json"); code != 0 {
		t.Fatalf("exit %d: %s", code, r.errb.String())
	}
	var rows []trust.NodeRoot
	if err := json.Unmarshal(r.out.Bytes(), &rows); err != nil {
		t.Fatalf("not JSON: %v: %s", err, r.out.String())
	}
	by := map[string]trust.NodeRoot{}
	for _, row := range rows {
		by[row.Name] = row
	}
	if len(rows) != 4 {
		t.Fatalf("rows %+v", rows)
	}
	if n := by["reports-3"]; n.Status != "active" || n.RootVersion == nil || *n.RootVersion != 3 || n.NodeID == "" {
		t.Errorf("reports-3 = %+v", n)
	}
	if n := by["silent"]; n.Status != "pending" || n.RootVersion != nil {
		t.Errorf("silent = %+v", n)
	}
	if n := by["revoked-old"]; n.Status != "revoked" || n.RootVersion == nil || *n.RootVersion != 1 {
		t.Errorf("revoked-old = %+v", n)
	}
	if n := by["lies"]; n.RootVersion != nil {
		t.Errorf("a number past 2^53 is a report: %+v", n)
	}
	// The rows are the rule's input: the revoked one never holds a rotation up, the silent and the lying ones always do.
	var behind []string
	for _, n := range trust.NodesBehind(rows, 3) {
		behind = append(behind, n.Name)
	}
	if len(behind) != 2 || !(behind[0] == "silent" && behind[1] == "lies" || behind[0] == "lies" && behind[1] == "silent") {
		t.Errorf("behind %v", behind)
	}
	// Nothing but the five fields.
	if code := r.run("trust", "--json"); code != 0 {
		t.Fatal(r.errb.String())
	}
	for _, leak := range []string{"spki", "dns_", "192.0.2", "version_info", "bundles"} {
		if strings.Contains(r.out.String(), leak) {
			t.Errorf("the listing carries %q", leak)
		}
	}
	if code := r.run("trust"); code != 0 || !strings.Contains(r.out.String(), `"reports-3"`) || !strings.Contains(r.out.String(), "not reported") {
		t.Errorf("plain: exit %d, %q", code, r.out.String())
	}
	if code := r.run("trust", "extra"); code != 2 {
		t.Errorf("an argument: exit %d, want a usage error", code)
	}
}

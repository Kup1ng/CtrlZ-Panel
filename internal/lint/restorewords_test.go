package lint_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// wordsOf reads one string of a message catalogue by its path.
func wordsOf(t *testing.T, lang, file string, path ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "packages", "i18n", "messages", lang, file))
	if err != nil {
		t.Fatal(err)
	}
	var v any
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			t.Fatalf("%s %s has no %s", lang, file, strings.Join(path, "."))
		}
		v = m[p]
	}
	s, ok := v.(string)
	if !ok {
		t.Fatalf("%s %s has no text at %s", lang, file, strings.Join(path, "."))
	}
	return s
}

// A log that was rolled back by hand is cured for the nodes only by a restore that writes it anew (p4-nodes 5.5, p7-admin-ops 9.8). A
// restart of the hub turns its health green and leaves the nodes that hold the lost entries behind, so an alert about such a log that
// does not name the restore sends the operator to the step that hides the fault.
func TestTheAlertsOfALogTheNodesCannotFollowNameTheRestore(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		for _, kind := range []string{"log_view_stuck", "node_ahead_of_log"} {
			if text := wordsOf(t, lang, "admin.json", "alerts", kind, "text"); !strings.Contains(text, "sudo ctrlz restore full") {
				t.Errorf("%s alerts.%s.text does not name sudo ctrlz restore full", lang, kind)
			}
		}
	}
}

// A node that is removed without a revoke leaves its lost-data marks behind, they then count for every account (p5-analytics 6.5), and
// with the row gone nothing can clear them. So the step that removes a node, in the file and on the page, says to revoke it first.
func TestTheRetireRunbookSaysToRevokeBeforeTheRemoval(t *testing.T) {
	// The dialog that removes the node is the last place the operator can still act.
	for lang, word := range map[string]string{"en": "revoke it first", "fa": "اول باطلش کنید"} {
		if text := wordsOf(t, lang, "nodes.json", "node", "lifecycle", "remove", "text"); !strings.Contains(text, word) {
			t.Errorf("%s node.lifecycle.remove.text does not say to revoke the node first", lang)
		}
	}
	doc, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, ok := strings.Cut(string(doc), "\n## Retire a node\n")
	if !ok {
		t.Fatal("docs/runbooks/p4-nodes.md has no section Retire a node")
	}
	section, _, _ = strings.Cut(section, "\n## ")
	if !strings.Contains(section, "revoke it first") {
		t.Error("docs/runbooks/p4-nodes.md, Retire a node, does not say to revoke the node first")
	}
	for lang, word := range map[string]string{"en": "revoke it first", "fa": "اول باطلش کنید"} {
		if text := wordsOf(t, lang, "nodes.json", "runbook", "retire", "steps", "remove"); !strings.Contains(text, word) {
			t.Errorf("%s runbook.retire.steps.remove does not say to revoke the node first", lang)
		}
	}
}

package lint_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// otherSecretsSteps is the numbered list of "The other secrets" of the compromise page in one language.
func otherSecretsSteps(t *testing.T, lang string) []string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "content", lang, "tech", "compromise.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	_, section, found := strings.Cut(string(b), `\{#other-secrets\}`)
	_, list, open := strings.Cut(section, "<Steps>")
	list, _, closed := strings.Cut(list, "</Steps>")
	if !found || !open || !closed {
		t.Fatalf("%s: the list of the other secrets is gone", lang)
	}
	var steps []string
	for _, line := range strings.Split(list, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			steps = append(steps, line)
		}
	}
	return steps
}

// The exits of the locations are credentials that the database holds as typed (node_location_configs.fragment is not a sealed column), so the
// thief of the server has them without any key and a restore brings them back. The stolen-server steps have to name them, by the words the
// admin app shows on the screen where they are saved. Mutation: the step is dropped in either language.
func TestTheStolenServerStepsChangeTheExitCredentials(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		screen := wordsOf(t, lang, "nodes.json", "xray", "locations", "title")
		if !strings.Contains(strings.Join(otherSecretsSteps(t, lang), "\n"), screen) {
			t.Errorf("%s: no step of the other secrets sends the operator to %q", lang, screen)
		}
	}
}

// Deactivating the ACME account revokes nothing, and until it is done the thief orders with it. So the list looks in the Certificate
// Transparency logs again after the account is replaced, and the new certificates, which then come from the new account, follow. Mutations: the
// second look is dropped; the new certificates are asked for before the account is replaced.
func TestTheStolenServerStepsLookInTheLogsAfterTheAccountIsReplaced(t *testing.T) {
	for lang, words := range map[string]struct{ account, issue string }{
		"en": {"Deactivate the account", "issue or upload new certificates"},
		"fa": {"Deactivate the account", "گواهی‌های تازه صادر یا بارگذاری کنید"},
	} {
		list := strings.Join(otherSecretsSteps(t, lang), "\n")
		account := strings.Index(list, words.account)
		look := strings.LastIndex(list, "Certificate Transparency")
		issue := strings.Index(list, words.issue)
		if account < 0 || look < account || issue < look {
			t.Errorf("%s: the account step is at %d, the last look in the logs at %d, the new certificates at %d; want them in this order", lang, account, look, issue)
		}
	}
}

// A deactivation clears the account's key and keeps its external account binding keys, and the next account is registered with them. The thief
// opens them as it opens the key, so the account step sends the operator to replace them, by the title of the fields on the settings page, before
// the terms are accepted again. Mutation: the sentence is dropped.
func TestTheStolenServerStepsReplaceTheEABKeys(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		fields := wordsOf(t, lang, "ops.json", "acme", "eab", "title")
		var account string
		for _, step := range otherSecretsSteps(t, lang) {
			if strings.HasPrefix(step, "3. ") {
				account = step
			}
		}
		if !strings.Contains(account, "Deactivate the account") || !strings.Contains(account, fields) {
			t.Errorf("%s: the account step does not send the operator to %q", lang, fields)
		}
	}
}

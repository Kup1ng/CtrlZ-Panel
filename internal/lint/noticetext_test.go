package lint_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// TestEveryNoticeKindTheAdminActsWriteHasItsText ties a notice kind to its words (P7B2-r2-1). The panel looks up `shell.bell.kinds.<kind>` and,
// when it finds nothing, shows "New notification" with no sentence, so a critical notice of an administrator's act on the account would reach
// the owner with no word of what happened. No other check linked the two: the kinds are strings in SQL and Go, the text is JSON.
func TestEveryNoticeKindTheAdminActsWriteHasItsText(t *testing.T) {
	root := repoRoot(t)
	kinds := map[string]string{}
	for _, k := range store.SecurityNoticeKinds() {
		kinds[k] = "store.SecurityNoticeKinds"
	}
	// The kinds the admin functions of migration 0140 insert: the literal after VALUES (v_tenant, and the branches of the CASE that picks one.
	sql, err := os.ReadFile(filepath.Join(root, "migrations", "postgres", "src", "0140_p7_admin_ops_functions.sql"))
	if err != nil {
		t.Fatal(err)
	}
	insertRe := regexp.MustCompile(`(?s)INSERT INTO ctrlz\.notifications.*?;`)
	literalRe := regexp.MustCompile(`(?:THEN|ELSE|v_tenant,)\s*'([a-z_]+)'`)
	for _, stmt := range insertRe.FindAllString(string(sql), -1) {
		for _, m := range literalRe.FindAllStringSubmatch(stmt, -1) {
			kinds[m[1]] = "migration 0140"
		}
	}
	// The kinds the admin API writes through AdminNotify.
	files, _ := filepath.Glob(filepath.Join(root, "internal", "adminapi", "*.go"))
	notifyRe := regexp.MustCompile(`AdminNotify\("([a-z_]+)"`)
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range notifyRe.FindAllStringSubmatch(string(b), -1) {
			kinds[m[1]] = "internal/adminapi"
		}
	}
	// The kinds of the change of a number (0212), written the same way.
	phoneSQL, err := os.ReadFile(filepath.Join(root, "migrations", "postgres", "src", "0212_p8_admin_phone_change.sql"))
	if err != nil {
		t.Fatal(err)
	}
	for _, stmt := range insertRe.FindAllString(string(phoneSQL), -1) {
		for _, m := range literalRe.FindAllStringSubmatch(stmt, -1) {
			if strings.HasPrefix(m[1], "admin_") {
				kinds[m[1]] = "migration 0212"
			}
		}
	}
	// The scan must have found the kinds this test exists for, or a changed SQL layout would leave it checking nothing.
	for _, want := range []string{"admin_password_reset", "admin_totp_reset", "admin_passkeys_reset", "admin_account_delete", "account_undeleted", "profile_unlocked_by_admin",
		"admin_phone_change_requested", "admin_phone_change_ended", "admin_phone_changed"} {
		if _, ok := kinds[want]; !ok {
			t.Fatalf("the scan did not find the kind %s", want)
		}
	}

	for _, lang := range []string{"en", "fa"} {
		b, err := os.ReadFile(filepath.Join(root, "packages", "i18n", "messages", lang, "shell.json"))
		if err != nil {
			t.Fatal(err)
		}
		var doc struct {
			Bell struct {
				Kinds map[string]struct{ Title, Text string } `json:"kinds"`
			} `json:"bell"`
		}
		if err := json.Unmarshal(b, &doc); err != nil {
			t.Fatal(err)
		}
		var names []string
		for k := range kinds {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			e, ok := doc.Bell.Kinds[k]
			if !ok || strings.TrimSpace(e.Title) == "" || strings.TrimSpace(e.Text) == "" {
				t.Errorf("%s: the notice kind %s (from %s) has no title and text under bell.kinds", lang, k, kinds[k])
			}
		}
	}
}

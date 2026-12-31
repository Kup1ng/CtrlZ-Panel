package lint_test

import (
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The node runbook tells an operator what to do on a live host, in words that exist three times: the file and the page's two
// languages. A step that is wrong there takes a healthy node away from its clients or leaves an alert that never ends, so the
// sentences that keep it from doing that are held here. runbookDoc.test.ts holds the step counts.

// runbookItem is the numbered item of one section of docs/runbooks/p4-nodes.md.
func runbookItem(t *testing.T, section, number string) string {
	t.Helper()
	text := strings.ReplaceAll(slurp(t, filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md")), "\r\n", "\n")
	_, rest, ok := strings.Cut(text, "\n## "+section+"\n")
	if !ok {
		t.Fatalf("docs/runbooks/p4-nodes.md has no section %q", section)
	}
	body, _, _ := strings.Cut(rest, "\n## ")
	for _, line := range strings.Split(body, "\n") {
		if strings.HasPrefix(line, number+". ") {
			return line
		}
	}
	t.Fatalf("section %q has no item %s", section, number)
	return ""
}

func wantAll(t *testing.T, where, text string, want ...string) {
	t.Helper()
	for _, w := range want {
		if !strings.Contains(strings.ToLower(text), strings.ToLower(w)) {
			t.Errorf("%s lacks %q", where, w)
		}
	}
}

// The alert stands for any drop or limit that is not only about unused TCP ports (Node hostcheck.JudgeRuleset), so a fail2ban
// ban or an ICMP limit keeps it up although neither touches DNS. Mutations caught: the port list gone from the page or differing from the file's; the removal step going back to the rules
// that touch DNS; an example dropped; a word of a step that the page has no term for, which fails when the page is drawn.
func TestTechDocsPacketFilterStepRemovesEveryCountedRule(t *testing.T) {
	terms := firstMatch(t, "packages/ui/src/admin/runbook/RunbookPage.tsx", `const NFT_TERMS = \{(.*)\};`)
	placeholder := regexp.MustCompile(`\{([a-z]+)\}`)
	for _, lang := range []string{"en", "fa"} {
		for _, step := range []string{"journal", "list", "remove", "provider", "wait"} {
			for _, m := range placeholder.FindAllStringSubmatch(wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", step), -1) {
				if !strings.Contains(terms, m[1]+": ") {
					t.Errorf("%s runbook.hostFilter.steps.%s names {%s}, which NFT_TERMS does not have", lang, step, m[1])
				}
			}
		}
		wantAll(t, lang+" runbook.hostFilter.steps.remove", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "remove"), "{ban}", "{invalid}", "{icmp}")
	}
	wantAll(t, "NFT_TERMS", terms, `"fail2ban"`, `"ct state invalid drop"`, `"ICMP"`)
	// An admin reading the page alone must be able to tell whether a TCP port rule is one the node uses.
	for _, lang := range []string{"en", "fa"} {
		wantAll(t, lang+" runbook.hostFilter.steps.list", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "list"), "{ports}")
	}
	wantAll(t, "NFT_TERMS", terms, `ports: "53, 80, 443, 853, 9444, 20000-20255"`)
	wantAll(t, "packet filter step 2 of the file", runbookItem(t, "Packet filter on a node host", "2"), "53, 80, 443, 853, 9444 and 20000 to 20255")
	item := runbookItem(t, "Packet filter on a node host", "3")
	wantAll(t, "packet filter step 3 of the file", item, "every rule that step 2 counts", "fail2ban", "ct state invalid drop", "ICMP", "Only a rule that matches nothing but TCP destination ports")
}

// Without NAT the advertised address is the bind address, so a bind change alone leaves nothing listening where clients are
// sent. Mutations caught: the advertised step optional again; the warning on the bind step or on the exchange of the two
// roles dropped; the last check going back to "connected", which stays true while no client reaches the node; the free pair
// again sent to the Addresses tab, which has no field for it; the firewall step again promising the enrolment source, which
// the panel drops in the common case (hostfw.PanelSource); the page's advertised step without its shut-out warning.
func TestTechDocsAddressMoveDoesNotLeaveANodeUnreached(t *testing.T) {
	for _, lang := range []string{"en", "fa"} {
		for _, path := range [][]string{{"intro"}, {"steps", "bind"}, {"steps", "swap"}, {"steps", "advertised"}} {
			wantAll(t, lang+" runbook.move."+strings.Join(path, "."), wordsOf(t, lang, "nodes.json", append([]string{"runbook", "move"}, path...)...), "NAT")
		}
		// The last step asks for what the node page shows, in the page's own words.
		wantAll(t, lang+" runbook.move.steps.giveBack", wordsOf(t, lang, "nodes.json", "runbook", "move", "steps", "giveBack"),
			wordsOf(t, lang, "nodes.json", "health", "serving"), wordsOf(t, lang, "nodes.json", "node", "summary", "roleChecked"))
		wantAll(t, lang+" node.bind.text", wordsOf(t, lang, "nodes.json", "node", "bind", "text"), "NAT")
	}
	for lang, w := range map[string]struct{ free, text, shutOut, enrolled string }{
		"en": {"save both free fields on the Overview tab in one save", "DNS and proxy bind addresses are changed on the Addresses tab", "a host that still dials from it is shut out", "address it enrolled from"},
		"fa": {"هر دو فیلد رایگان را در زبانهٔ نمای کلی در یک ذخیره", "نشانی‌های اتصال DNS و پروکسی در زبانهٔ نشانی‌ها", "هنوز از آن وصل می‌شود بیرون می‌ماند", "نشانی‌ای که با آن ثبت شده"},
	} {
		wantAll(t, lang+" runbook.move.intro", wordsOf(t, lang, "nodes.json", "runbook", "move", "intro"), w.free)
		wantAll(t, lang+" node.addresses.text", wordsOf(t, lang, "nodes.json", "node", "addresses", "text"), w.text)
		wantAll(t, lang+" runbook.move.steps.advertised", wordsOf(t, lang, "nodes.json", "runbook", "move", "steps", "advertised"), w.shutOut)
		host := wordsOf(t, lang, "nodes.json", "runbook", "move", "steps", "host")
		// The source is named by the label the Overview tab gives it.
		wantAll(t, lang+" runbook.move.steps.host", host, wordsOf(t, lang, "nodes.json", "node", "addresses", "panelSource"))
		if strings.Contains(host, w.enrolled) {
			t.Errorf("%s runbook.move.steps.host promises the enrolment source", lang)
		}
	}
	if one := runbookItem(t, "Move a node to a new address", "1"); strings.Contains(one, "the source it enrolled from") || !strings.Contains(one, "Source address toward the panel") {
		t.Error("move step 1 of the file must name the source the Overview tab shows, not the enrolment source")
	}
	wantAll(t, "the move section of the file", slurp(t, filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md")), "save both free fields on the Overview tab in one save")
	wantAll(t, "en runbook.move.steps.advertised", wordsOf(t, "en", "nodes.json", "runbook", "move", "steps", "advertised"), "this step is required")
	wantAll(t, "fa runbook.move.steps.advertised", wordsOf(t, "fa", "nodes.json", "runbook", "move", "steps", "advertised"), "این گام لازم است")
	wantAll(t, "move step 4 of the file", runbookItem(t, "Move a node to a new address", "4"), "without NAT do not exchange them")
	wantAll(t, "move step 5 of the file", runbookItem(t, "Move a node to a new address", "5"), "this step is not a choice")
	wantAll(t, "move step 6 of the file", runbookItem(t, "Move a node to a new address", "6"), "State is Serving", "Role check")
}

// The node's check does not read every form of rule (a verdict map raises nothing), so no text may let an admin read a
// quiet panel as a host with no filter. Mutation caught: any of these going back to the unqualified promise of an alert.
func TestTechDocsDoNotPromiseAnAlertForEveryFilter(t *testing.T) {
	for lang, words := range map[string]string{"en": "does not prove", "fa": "ثابت نمی‌کند"} {
		for _, path := range [][]string{{"givenUp", "fixedNote"}, {"runbook", "outside", "text"}} {
			wantAll(t, lang+" "+strings.Join(path, "."), wordsOf(t, lang, "nodes.json", path...), words)
		}
		wantAll(t, lang+" overview, ports", pageSection(t, lang, "overview", "ports"), words)
	}
	outside := slurp(t, filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md"))
	wantAll(t, "the runbook file", outside, "no alert does not prove there is no filter")
}

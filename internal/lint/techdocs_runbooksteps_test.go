package lint_test

import (
	"path/filepath"
	"regexp"
	"slices"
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

// The alert stands for a rule that reaches the node's traffic (Node hostcheck.JudgeRuleset): the node's own ports and the ports
// its replies come back to, at output also the clients' ports and those the node asks. A ban on port 22, `ct state invalid`, a
// ping rule and an inbound rule for a foreign address are left alone, so a step that tells the operator to remove them takes a
// protection away for nothing, and a step that lets a counted rule stay leaves an alert that never ends. Mutations caught: a
// port range gone from the page or from the file; the removal step going back to "only unused TCP ports may stay"; one of the
// rules that do not count dropped from it, a cloud image's own output rules and the multicast drop behind an accept of
// ICMPv6 among them (an operator told to remove all else takes the image's protection
// away); a word of a step that the page has no term for, which fails when the page is drawn.
func TestTechDocsPacketFilterStepRemovesEveryCountedRule(t *testing.T) {
	terms := firstMatch(t, "packages/ui/src/admin/runbook/RunbookPage.tsx", `const NFT_TERMS = \{(.*)\};`)
	placeholder := regexp.MustCompile(`\{([a-z]+)\}`)
	for _, lang := range []string{"en", "fa"} {
		paths := [][]string{{"runbook", "outside", "unjudged"}}
		for _, step := range []string{"journal", "list", "remove", "provider", "wait"} {
			paths = append(paths, []string{"runbook", "hostFilter", "steps", step})
		}
		for _, path := range paths {
			for _, m := range placeholder.FindAllStringSubmatch(wordsOf(t, lang, "nodes.json", path...), -1) {
				if !strings.Contains(terms, m[1]+": ") {
					t.Errorf("%s %s names {%s}, which NFT_TERMS does not have", lang, strings.Join(path, "."), m[1])
				}
			}
		}
		wantAll(t, lang+" runbook.hostFilter.steps.list", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "list"),
			"{hooks}", "{words}", "{inbound}", "{ports}", "{replies}", "{output}", "{floor}", "{clock}", "{nat}")
		wantAll(t, lang+" runbook.hostFilter.steps.remove", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "remove"),
			"{ban}", "{invalid}", "{echo}", "{inbound}", "{icmp}",
			"{multicast}", "{icmpsix}", "{output}", "{cloud}", "{platform}", "{loopback}", "{xtmatch}", "{xtmatches}", "{banaction}")
		wantAll(t, lang+" runbook.hostFilter.steps.provider", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "provider"), "{replies}")
	}
	for lang, w := range map[string]struct{ mayStay, first, old string }{
		"en": {"these do not count and may stay", "starting with the one the journal names", "only a rule that matches nothing"},
		"fa": {"این‌ها حساب نیستند و می‌توانند بمانند", "از قاعده‌ای شروع کنید که گزارش نام برده است", "فقط قاعده‌ای می‌تواند بماند"},
	} {
		remove := wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "remove")
		wantAll(t, lang+" runbook.hostFilter.steps.remove", remove, w.mayStay, w.first)
		if strings.Contains(strings.ToLower(remove), w.old) {
			t.Errorf("%s runbook.hostFilter.steps.remove says again that only a rule about unused TCP ports may stay", lang)
		}
	}
	wantAll(t, "NFT_TERMS", terms, `ports: "53, 80, 443, 853, 5300, 9444, 20000-20255"`, `replies: "10240-41999"`, `floor: "10240"`,
		`clock: "123, 4460"`, `inbound: "ingress, prerouting, input"`, `ban: "fail2ban"`, `invalid: "ct state invalid"`, `echo: "echo-request"`, `icmp: "ICMP"`,
		`icmpsix: "ICMPv6"`, `multicast: "ff00::/8"`, `cloud: "169.254.0.0/16"`, `platform: "168.63.129.16"`,
		`loopback: "127.0.0.0/8"`, `xtmatch: "xt match"`, `xtmatches: "conntrack, icmp, multiport"`, `banaction: "banaction = nftables"`)
	// An operator who filters at the provider instead must not lose the way into the host or the replies the node waits for, and a
	// port another service needs closed must not be open between step 3 and step 4. A block of a source made on the host is a rule
	// the node counts, so no text may send it there.
	for lang, w := range map[string]struct{ first, ssh, source string }{
		"en": {"before you remove it (step 4)", "TCP 22", "block a source at the provider"},
		"fa": {"پیش از برداشتنش", "TCP ۲۲", "یک مبدا را نزد ارائه‌دهنده ببندید"},
	} {
		wantAll(t, lang+" runbook.hostFilter.steps.remove", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "remove"), w.first)
		wantAll(t, lang+" runbook.hostFilter.steps.provider", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "provider"), w.ssh)
		wantAll(t, lang+" runbook.outside.text", wordsOf(t, lang, "nodes.json", "runbook", "outside", "text"), w.source)
	}
	wantAll(t, "packet filter step 4 of the file", runbookItem(t, "Packet filter on a node host", "4"), "TCP 22", "10240 to 41999")
	wantAll(t, "the section outside the panel of the file", slurp(t, filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md")), "Block a source at the provider")
	wantAll(t, "packet filter step 2 of the file", runbookItem(t, "Packet filter on a node host", "2"),
		"53, 80, 443, 853, 5300, 9444 and 20000 to 20255", "10240 to 41999", "every port from 10240 up, 123, 4460", "type `nat`")
	item := runbookItem(t, "Packet filter on a node host", "3")
	wantAll(t, "packet filter step 3 of the file", item, "every rule that step 2 counts", "starting with the one the journal names",
		"these do not count and may stay", "a ban on port 22", "fail2ban", "ct state invalid drop", "icmp type echo-request",
		"a rule for a destination address this host does not hold", "`127.0.0.0/8` and every address of the host count as the node's",
		"before you remove it (step 4)", "`xt match`", "banaction = nftables", "a chain whose policy is drop, still count",
		"`ip6 daddr ff00::/8`) placed after an accept of ICMPv6", "`169.254.0.0/16` or is `168.63.129.16`", "unless it can stop UDP 53")
	if strings.Contains(item, "Only a rule that matches nothing") {
		t.Error("packet filter step 3 of the file says again that only a rule about unused TCP ports may stay")
	}
}

// nodeHostFilterCodes are the codes of the journal lines of the Node's packet filter check, sorted: the one list that the page,
// the runbook file and the recorded copy of the Node's lines are held against.
var nodeHostFilterCodes = []string{"host_filter_found", "host_filter_unread"}

// The operator finds the rule by the journal. Mutations caught: a code in the copy of the Node's lines that this list and the
// texts do not have (a third line of a newer Node, seen when the copy is renewed); a code renamed in the page or the file; the
// grep narrowed to one code, which then finds nothing on a node in the other state; a language that does not name a line.
func TestTechDocsPacketFilterJournalLinesAreTheNodes(t *testing.T) {
	recorded := slurp(t, filepath.Join(repoRoot(t), "internal", "lint", "testdata", "node-hostfilter-codes.txt"))
	var codes []string
	for _, m := range regexp.MustCompile(`"(host_filter[a-z_]*)"`).FindAllStringSubmatch(recorded, -1) {
		codes = append(codes, m[1])
	}
	slices.Sort(codes)
	if !slices.Equal(codes, nodeHostFilterCodes) {
		t.Fatalf("the recorded lines of the Node name the codes %q, the texts are held against %q", codes, nodeHostFilterCodes)
	}
	terms := firstMatch(t, "packages/ui/src/admin/runbook/RunbookPage.tsx", `const NFT_TERMS = \{(.*)\};`)
	grep := firstMatch(t, "packages/ui/src/admin/runbook/RunbookPage.tsx", `"sudo journalctl -u ctrlz-agent \| grep ([a-z_]+)"`)
	item := runbookItem(t, "Packet filter on a node host", "1")
	wantAll(t, "packet filter step 1 of the file", item, "`sudo journalctl -u ctrlz-agent | grep "+grep+"`")
	for _, code := range nodeHostFilterCodes {
		if !strings.HasPrefix(code, grep) {
			t.Errorf("the command of the page greps %q, which does not find %s", grep, code)
		}
		// The page's term for a code is what follows the common part of the two.
		term := strings.TrimPrefix(code, "host_filter_")
		wantAll(t, "NFT_TERMS", terms, term+`: "`+code+`"`)
		wantAll(t, "packet filter step 1 of the file", item, "`"+code+"`")
		for _, lang := range []string{"en", "fa"} {
			wantAll(t, lang+" runbook.hostFilter.steps.journal", wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "steps", "journal"), "{"+term+"}")
		}
	}
}

// The short text of the alert on the Updates and Trust pages stands for a found rule and for an unread ruleset alike, and the
// rule may be about any address of the host. Mutations caught: the advice to remove the rule at the DNS address come back; the
// unread case gone; the pointer to the runbook's section gone or naming a title the section does not have.
func TestTechDocsPacketFilterAlertTextPointsAtTheRunbook(t *testing.T) {
	for lang, w := range map[string]struct{ unread, dnsAddress string }{
		"en": {"could not read", "dns address"},
		"fa": {"نتوانسته قواعد میزبان را بخواند", "نشانی DNS"},
	} {
		text := wordsOf(t, lang, "ops.json", "alerts", "kinds", "host_filter", "text")
		wantAll(t, lang+" ops alerts.kinds.host_filter.text", text, w.unread, wordsOf(t, lang, "nodes.json", "runbook", "hostFilter", "title"))
		if strings.Contains(strings.ToLower(text), strings.ToLower(w.dnsAddress)) {
			t.Errorf("%s ops alerts.kinds.host_filter.text speaks of the DNS address alone", lang)
		}
	}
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

// The node's check does not judge every filter (no chain at postrouting or at netdev egress is read), so no text may let an
// admin read a quiet panel as a host with no filter. Mutations caught: any of these going back to the unqualified promise of an
// alert; one of the two hooks gone from the section outside the panel; the sentence about a verdict map, which the node judges
// since Node main da2af5c, come back.
func TestTechDocsDoNotPromiseAnAlertForEveryFilter(t *testing.T) {
	for lang, words := range map[string]string{"en": "does not prove", "fa": "ثابت نمی‌کند"} {
		for _, path := range [][]string{{"givenUp", "fixedNote"}, {"runbook", "outside", "text"}} {
			wantAll(t, lang+" "+strings.Join(path, "."), wordsOf(t, lang, "nodes.json", path...), words)
		}
		wantAll(t, lang+" overview, ports", pageSection(t, lang, "overview", "ports"), words)
		wantAll(t, lang+" runbook.outside.unjudged", wordsOf(t, lang, "nodes.json", "runbook", "outside", "unjudged"), "{unjudged}", "{redirects}")
	}
	wantAll(t, "NFT_TERMS", firstMatch(t, "packages/ui/src/admin/runbook/RunbookPage.tsx", `const NFT_TERMS = \{(.*)\};`),
		`unjudged: "postrouting, netdev egress"`, `redirects: "dnat, redirect, tproxy"`)
	_, outside, ok := strings.Cut(slurp(t, filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md")), "## Outside the panel")
	if !ok {
		t.Fatal("docs/runbooks/p4-nodes.md has no section Outside the panel")
	}
	wantAll(t, "the section outside the panel of the file", outside, "no alert does not prove there is no filter", "`postrouting`", "netdev hook `egress`")
	if strings.Contains(outside, "verdict map") {
		t.Error("the section outside the panel says again that a verdict map is not seen")
	}
}

// A bind change does not keep a proxied connection for ever: it ends with the drain of the old Xray, and at once in two cases
// (p4b-proxy 7.5, 9.1). Mutations caught: the admin page or the runbook again promising that open connections stay, or losing
// one of the two cases; the retry of a proxy listener given the 30 seconds of an address that is not local (the node's
// proxy.BindRetry is 5 seconds).
func TestTechDocsBindChangeSaysWhenProxiedConnectionsEnd(t *testing.T) {
	for lang, w := range map[string]struct{ minutes, wireguard, retry string }{
		"en": {"about 10 minutes", "WireGuard", "every 5 seconds"},
		"fa": {"حدود ۱۰ دقیقه", "وایرگارد", "هر ۵ ثانیه"},
	} {
		change := wordsOf(t, lang, "nodes.json", "node", "addressesTab", "change")
		for _, want := range []string{w.minutes, w.wireguard, "Xray"} {
			if !strings.Contains(change, want) {
				t.Errorf("%s: the note of a bind change lacks %q: %q", lang, want, change)
			}
		}
		if got := wordsOf(t, lang, "nodes.json", "node", "bind", "errors", "proxy_failed"); !strings.Contains(got, w.retry) {
			t.Errorf("%s: proxy_failed does not say %q: %q", lang, w.retry, got)
		}
	}
	page := slurp(t, filepath.Join(repoRoot(t), "docs", "runbooks", "p4-nodes.md"))
	for _, want := range []string{"about 10 minutes later", "With a `wireguard` exit they end at once", "`direct` connections on a node that has had no exit"} {
		if !strings.Contains(page, want) {
			t.Errorf("the move of a node does not say %q", want)
		}
	}
}

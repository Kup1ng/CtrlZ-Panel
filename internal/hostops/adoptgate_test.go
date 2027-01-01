package hostops

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"strings"
	"testing"
)

func goldenGateInput() GateInput {
	return GateInput{
		Probes: []netip.Addr{netip.MustParseAddr("2001:db8::10"), netip.MustParseAddr("192.0.2.20"), netip.MustParseAddr("192.0.2.10"),
			netip.MustParseAddr("::ffff:192.0.2.10"), {}},
		RoleProbes: []netip.Addr{netip.MustParseAddr("192.0.2.11")},
		DockerIfs:  []string{"lo", "eth0", "br-lan", "docker0", "br-0123456789ab", "br-cz-app"},
	}
}

// The whole text of gate.nft. Mutation: any change of a chain, a priority, a port, a set or the order of two rules fails; so does taking br-lan
// or eth0 for a bridge of Docker, writing an address twice and writing a mapped address as IPv6.
func TestAdoptGateMatchesTheGoldenFile(t *testing.T) {
	want, err := os.ReadFile("testdata/adoptgate.golden")
	if err != nil {
		t.Fatal(err)
	}
	got := RenderAdoptGate(goldenGateInput())
	if got != string(want) {
		t.Fatalf("gate.nft differs from testdata/adoptgate.golden:\n%s", got)
	}
}

// gateRules are the rule lines of one chain, in order, without comments.
func gateRules(t *testing.T, text, chain string) []string {
	t.Helper()
	_, body, ok := strings.Cut(text, "\tchain "+chain+" {\n")
	if !ok {
		t.Fatalf("no chain %s", chain)
	}
	body, _, ok = strings.Cut(body, "\n\t}")
	if !ok {
		t.Fatalf("chain %s does not end", chain)
	}
	var out []string
	for _, l := range strings.Split(body, "\n") {
		l = strings.TrimSpace(l)
		if l != "" && !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return out
}

// The sentences of 6.2 as properties of the text, which a change of the golden file alone can not take away.
func TestAdoptGateRules(t *testing.T) {
	text := RenderAdoptGate(goldenGateInput())
	hooks := map[string]string{
		"prerouting": "type filter hook prerouting priority -350; policy accept;",
		"forward":    "type filter hook forward priority 10; policy accept;",
		"input":      "type filter hook input priority 10; policy accept;",
	}
	for chain, hook := range hooks {
		rules := gateRules(t, text, chain)
		// Mutation: 9443 at priority 0 or below would record a source that the host firewall then drops.
		if rules[0] != hook {
			t.Errorf("%s is hooked by %q, want %q", chain, rules[0], hook)
		}
		for _, r := range rules[1:] {
			// Mutation: a rule that names 22, 123 or 4460, in any form, fails.
			for _, port := range []string{"22", "123", "4460"} {
				if strings.Contains(" "+strings.NewReplacer(",", " ", "{", " ", "}", " ").Replace(r)+" ", " "+port+" ") {
					t.Errorf("%s names port %s: %q", chain, port, r)
				}
			}
			// Mutation: a ct state on the drop of 9443 lets an open connection of a node go on.
			if strings.Contains(r, "tcp dport 9443") && strings.Contains(r, "ct ") {
				t.Errorf("%s asks the state of a connection to 9443: %q", chain, r)
			}
			// Mutation: an accept that is not narrowed to the hub on its way out lets the worker reach a probe address with what it has
			// queued, or opens the gate.
			if strings.HasSuffix(r, " accept") && !strings.HasPrefix(r, `iifname "br-cz-hubin" oifname != @docker_ifs `) {
				t.Errorf("%s accepts %q", chain, r)
			}
		}
	}
	pre := gateRules(t, text, "prerouting")
	// Mutation: `ct state new` here matches nothing before connection tracking, and nft loads it without a word.
	if len(pre) != 2 || pre[1] != `iifname != "lo" iifname != @docker_ifs tcp dport { 80, 443 } drop` {
		t.Errorf("prerouting: %q", pre)
	}
	forward := gateRules(t, text, "forward")
	drop9443, records := -1, []int{}
	for i, r := range forward {
		if strings.HasSuffix(r, "tcp dport 9443 drop") {
			drop9443 = i
		}
		if strings.Contains(r, "add @seen9443_") {
			records = append(records, i)
			// Mutation: record and drop in one rule lets the packet through once the set is full.
			if strings.HasSuffix(r, "drop") || !strings.Contains(r, "tcp flags & (syn | ack) == syn") {
				t.Errorf("the record rule: %q", r)
			}
		}
	}
	// Mutation: the drop before the record leaves the set empty, and the commit then refuses every node.
	if len(records) != 2 || drop9443 < 0 || records[0] > drop9443 || records[1] > drop9443 {
		t.Errorf("records at %v, drop at %d", records, drop9443)
	}
	if last := forward[len(forward)-1]; last != gateFromBridges+" ct state new drop" {
		t.Errorf("forward ends with %q", last)
	}
	for _, r := range forward {
		if strings.Contains(r, "@seen9443") && strings.Contains(r, "@docker_ifs") && !strings.HasPrefix(r, gateOutside) {
			t.Errorf("a container's own connection is recorded: %q", r)
		}
	}
	// Without probes the gate still closes everything.
	bare := RenderAdoptGate(GateInput{})
	if strings.Contains(bare, "elements = { }") || !strings.Contains(bare, `elements = { "br-cz-app", `) {
		t.Errorf("an input with no address:\n%s", bare)
	}
}

// What counts as a loaded chain, over the listing nft gives: it names priorities, so only the hook and a drop are asked. Mutation: asking the
// number fails the named row; asking the hook alone passes a chain that drops nothing.
func TestAdoptGateChainReadBack(t *testing.T) {
	const named = "table inet ctrlz_gate {\n\tchain prerouting {\n\t\ttype filter hook prerouting priority raw - 50; policy accept;\n" +
		"\t\tiifname != \"lo\" iifname != @docker_ifs tcp dport { 80, 443 } drop\n\t}\n}\n"
	for name, c := range map[string]struct {
		listing string
		want    bool
	}{
		"as nft prints it": {named, true},
		"no rule":          {"chain prerouting {\n type filter hook prerouting priority raw - 50; policy drop;\n }\n", false},
		"no hook":          {"chain prerouting {\n tcp dport 80 drop\n }\n", false},
		"another hook":     {strings.ReplaceAll(named, "hook prerouting", "hook input"), false},
		"empty":            {"", false},
	} {
		if got := gateChainHolds("prerouting", c.listing); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A gate file counts only with all three chains, hooked and dropping: nft takes less, so this look is what Armed and the way back go by.
// Mutation: a chain or its drop not asked for.
func TestAdoptGateText(t *testing.T) {
	good := RenderAdoptGate(goldenGateInput())
	for name, c := range map[string]struct {
		text string
		want bool
	}{
		"as rendered":             {good, true},
		"with no address":         {RenderAdoptGate(GateInput{}), true},
		"empty":                   {"", false},
		"only the delete lines":   {AdoptGateDelete(), false},
		"cut before its chains":   {good[:strings.Index(good, "\tchain prerouting")], false},
		"cut before the last one": {good[:strings.Index(good, "\tchain input")], false},
		"no drop in prerouting":   {strings.Replace(good, "{ 80, 443 } drop", "{ 80, 443 } accept", 1), false},
		"no hook in input":        {strings.Replace(good, "hook input priority", "hook output priority", 1), false},
		"another table":           {strings.ReplaceAll(good, "table inet ctrlz_gate", "table inet ctrlz_panel"), false},
	} {
		if got := gateTextHolds(c.text); got != c.want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// A gate nft refuses does not take the place of the last good one, which the boot rule loads. Mutation: writing gate.nft without the check.
func TestAdoptGateThatNftRefusesReplacesNothing(t *testing.T) {
	h := newAdoptHost(t)
	h.begin()
	if err := h.g.Arm(context.Background(), h.gate); err != nil {
		t.Fatal(err)
	}
	before := h.gateFile()
	h.refuse = "nft -c -f"
	other := h.gate
	other.Probes = []netip.Addr{netip.MustParseAddr("192.0.2.99")}
	err := h.g.Arm(context.Background(), other)
	var ee *ExitError
	if !errors.As(err, &ee) {
		t.Fatalf("%v, want nft's refusal", err)
	}
	if h.gateFile() != before {
		t.Fatal("a gate that nft refuses was written")
	}
}

package hostops

// The gate of `ctrlz adopt` (P7 panel conversion 6.2): an nftables table of its own, inet ctrlz_gate, that keeps the panel closed to
// everybody outside while it is converted. `ctrlz firewall apply` replaces its own two tables and leaves this one, so the gate stays
// through the takeover of the host.
//
// The table only ever drops. Every chain has policy accept and an accept here ends this table alone, so the gate can not open anything the
// host firewall or Docker keeps shut. It names no port of SSH, NTP or NTS.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"slices"
	"strings"
)

// AdoptGateTable is the gate's table.
const AdoptGateTable = "ctrlz_gate"

const (
	// gateOutside is every interface but loopback and Docker's bridges. A bridge is named one by one and not as br-*, because a host
	// bridge such as br-lan is outside and must be closed with the rest.
	gateOutside = `iifname != "lo" iifname != @docker_ifs`
	// gateFromBridges is a container on its way out of the host.
	gateFromBridges = `iifname @docker_ifs oifname != @docker_ifs`
	// gateFromHub is the hub on its way out, the one container that probes (the same rule as the host firewall's). The probes are let
	// through from here alone: a worker on another bridge runs on the copied database, and a webhook or a proxy that lies at a node's
	// address on one of these ports would get its pending messages before the commit.
	gateFromHub = `iifname "br-cz-hubin" oifname != @docker_ifs`
	// gateSeenSize bounds the set of the sources that dialled 9443: a panel has two nodes today and 64 is the most its node file holds.
	gateSeenSize = 1024
)

// gateChains are the chains of the table, in the order they are written and read back.
func gateChains() []string { return []string{"prerouting", "forward", "input"} }

// GateInput is what the gate's text depends on.
type GateInput struct {
	// Probes and RoleProbes are the node file's two sets of the same names (hostfw.File): where the hub's prober, TXT check and role
	// check ask. A gate without them is still closed to everybody; only the probes fail while it stands.
	Probes, RoleProbes []netip.Addr
	// DockerIfs are the interfaces that exist when the file is written. Only docker0 and br-<12 hex> are taken from them; the eight
	// Compose bridges are always in the set, so a network that comes up later is known.
	DockerIfs []string
}

// AdoptGateDelete is the nft script that removes the gate. A bare `table` statement creates the table when it is absent, which makes the
// delete that follows safe, so the script can be run any number of times.
func AdoptGateDelete() string {
	return "table inet " + AdoptGateTable + "\ndelete table inet " + AdoptGateTable + "\n"
}

// RenderAdoptGate writes gate.nft. The text depends on its input alone, and nft loads it as one transaction that replaces a table of the
// same name, so writing and loading it again changes no rule. It empties the recorded set.
func RenderAdoptGate(in GateInput) string {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format, a...) }
	p("# Written by `ctrlz adopt` (P7 panel conversion 6.2). nft alone loads it, at boot too. It is removed when the run has its result.\n")
	p("%s", AdoptGateDelete())
	p("table inet %s {\n", AdoptGateTable)
	p("\tset docker_ifs {\n\t\ttype ifname\n\t\telements = { %s }\n\t}\n", quoteList(gateBridges(in.DockerIfs)))
	gateAddrSets(p, "probes", in.Probes)
	gateAddrSets(p, "role_probes", in.RoleProbes)
	for _, fam := range []string{"4", "6"} {
		p("\tset seen9443_%s {\n\t\ttype ipv%s_addr\n\t\tsize %d\n\t\tflags dynamic\n\t}\n", fam, fam, gateSeenSize)
	}

	p("\tchain prerouting {\n\t\ttype filter hook prerouting priority -350; policy accept;\n")
	// Before connection tracking (-200), so no rule here may ask the state of a connection: it would match nothing and `nft -c`
	// would not say so. Cutting open connections is wanted too, or a kept-alive one could go on writing.
	p("\t\t%s tcp dport { 80, 443 } drop\n\t}\n", gateOutside)

	// Priority 10 is behind the host firewall (-10 to 0) and Docker (0): a source is recorded only when both let its packet through to
	// the hub, which is what the commit asks of each node (7).
	p("\tchain forward {\n\t\ttype filter hook forward priority 10; policy accept;\n")
	// The record is a rule of its own: an add to a full set ends the rule it stands in, and the drop must not depend on it.
	for _, fam := range []string{"4", "6"} {
		p("\t\t%s tcp dport 9443 tcp flags & (syn | ack) == syn add @seen9443_%s { %s saddr }\n", gateOutside, fam, ipKeyword(fam))
	}
	p("\t\t%s tcp dport 9443 drop\n", gateOutside)
	// Nothing new leaves a container before the commit, so no message, certificate order or fetch goes out. The hub's probes stay true.
	for _, fam := range []string{"4", "6"} {
		p("\t\t%s %s daddr @probes_%s tcp dport { 53, 443, 853 } accept\n", gateFromHub, ipKeyword(fam), fam)
		p("\t\t%s %s daddr @role_probes_%s tcp dport 53 accept\n", gateFromHub, ipKeyword(fam), fam)
	}
	p("\t\t%s ct state new drop\n\t}\n", gateFromBridges)

	p("\tchain input {\n\t\ttype filter hook input priority 10; policy accept;\n")
	// 9443 reaches the input hook too, when Docker's userland proxy holds the port.
	p("\t\t%s tcp dport 9443 drop\n", gateOutside)
	// A container can not leave through a proxy or a resolver that runs on the host itself either.
	p("\t\tiifname @docker_ifs meta l4proto { tcp, udp } ct state new drop\n\t}\n}\n")
	return b.String()
}

func gateBridges(found []string) []string {
	names := append([]string{"docker0"}, ComposeBridges()...)
	for _, n := range found {
		if IsDockerNamedBridge(n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return slices.Compact(names)
}

// gateAddrSets writes name_4 and name_6, since an nft set holds one address family. Only the parsed form of an address is written.
func gateAddrSets(p func(string, ...any), name string, addrs []netip.Addr) {
	for _, fam := range []string{"4", "6"} {
		var in []netip.Addr
		for _, a := range addrs {
			a = a.Unmap()
			if a.IsValid() && a.Zone() == "" && a.Is4() == (fam == "4") {
				in = append(in, a)
			}
		}
		slices.SortFunc(in, netip.Addr.Compare)
		text := make([]string, 0, len(in))
		for _, a := range slices.Compact(in) {
			text = append(text, a.String())
		}
		p("\tset %s_%s {\n\t\ttype ipv%s_addr\n", name, fam, fam)
		if len(text) > 0 {
			p("\t\telements = { %s }\n", strings.Join(text, ", "))
		}
		p("\t}\n")
	}
}

// ErrAdoptGate is a gate that is not in the kernel as its file says.
var ErrAdoptGate = errors.New("hostops: the gate is not loaded")

// CloseGate is step 3 of 6.3: the window starts. It refuses unless the run is open without a result and Armed holds at this moment, so no
// caller can close the panel with no way back waiting.
func (g AdoptGuard) CloseGate(ctx context.Context) error {
	if err := g.running(); err != nil {
		return err
	}
	if err := g.Armed(ctx); err != nil {
		return err
	}
	return g.loadGate(ctx)
}

// ReloadGate is the gate of the way back (10 step 3): written anew, so a file that broke is repaired before Docker is started behind it, and
// loaded. It does not ask for an armed deadline, which may be what started the way back. It refuses whenever the decision table does not say
// to go back, so a run that has its result is never closed a second time.
//
// It needs no free space. A full disk is one of the reasons the way back runs (F3), and the step that frees the disk comes later: a file that
// holds the text already is not written again, and when the write fails the file that is there is loaded if it is a gate.
func (g AdoptGuard) ReloadGate(ctx context.Context, in GateInput) error {
	v, err := g.Verdict()
	if err != nil {
		return err
	}
	if v.Action != AdoptRevert {
		return fmt.Errorf("%w: the gate is closed again only on the way back", ErrAdoptNotRunning)
	}
	werr := g.writeGate(ctx, in)
	if werr != nil {
		if err := g.checkGateFile(ctx); err != nil {
			return fmt.Errorf("%w; the gate.nft that is there can not stand in: %w", werr, err)
		}
	}
	if err := g.loadGate(ctx); err != nil {
		return errors.Join(err, werr)
	}
	return nil
}

// checkGateFile is nil when gate.nft, as it stands, is a gate that nft takes. `nft -c` alone does not say so: nft takes an empty file, and
// one that was cut after its table and delete lines, so the chains are looked for in the text as well.
func (g AdoptGuard) checkGateFile(ctx context.Context) error {
	text, err := os.ReadFile(g.Paths.gateFile())
	if err != nil {
		return fmt.Errorf("gate.nft can not be read: %w", err)
	}
	if !gateTextHolds(string(text)) {
		return errors.New("gate.nft does not hold the gate's chains, each with a drop")
	}
	if _, err := g.call(ctx, "check the gate of the boot rule", "nft", "-c", "-f", g.Paths.gateFile()); err != nil {
		return fmt.Errorf("nft does not take gate.nft: %w", err)
	}
	return nil
}

// gateTextHolds says the text of a gate file declares the gate's table with each of its chains, hooked and with a drop.
func gateTextHolds(text string) bool {
	_, table, ok := strings.Cut(text, "\ntable inet "+AdoptGateTable+" {\n")
	if !ok {
		return false
	}
	for _, chain := range gateChains() {
		_, body, ok := strings.Cut(table, "\tchain "+chain+" {\n")
		if !ok {
			return false
		}
		body, _, ok = strings.Cut(body, "\n\t}")
		if !ok || !gateChainHolds(chain, body) {
			return false
		}
	}
	return true
}

// writeGate puts gate.nft in place. A text nft refuses never replaces the last good one.
func (g AdoptGuard) writeGate(ctx context.Context, in GateInput) error {
	if err := g.makeDir("make the work directory", g.Paths.Work, 0o700); err != nil {
		return err
	}
	return g.writeFile("write gate.nft", g.Paths.gateFile(), []byte(RenderAdoptGate(in)), 0o600, func(tmp string) error {
		if _, err := g.call(ctx, "check gate.nft", "nft", "-c", "-f", tmp); err != nil {
			return fmt.Errorf("nft refuses the gate: %w", err)
		}
		return nil
	})
}

func (g AdoptGuard) loadGate(ctx context.Context) error {
	if _, err := g.call(ctx, "load the gate", "nft", "-f", g.Paths.gateFile()); err != nil {
		return fmt.Errorf("%w: %w", ErrAdoptGate, err)
	}
	return g.GateLoaded(ctx)
}

// GateLoaded reads the gate back from the kernel: each of its chains is there, hooked, and drops. It is what the boot rule asks too.
func (g AdoptGuard) GateLoaded(ctx context.Context) error {
	for _, chain := range gateChains() {
		out, err := g.call(ctx, "read the "+chain+" chain", "nft", "list", "chain", "inet", AdoptGateTable, chain)
		if err != nil {
			return fmt.Errorf("%w: chain %s can not be listed: %w", ErrAdoptGate, chain, err)
		}
		if !gateChainHolds(chain, string(out)) {
			return fmt.Errorf("%w: chain %s is not hooked or drops nothing", ErrAdoptGate, chain)
		}
	}
	return nil
}

// gateChainHolds reads a listing of nft. The priority is not compared: nft prints it by name (`raw - 50`), and the file that was loaded is
// the one this package wrote.
func gateChainHolds(chain, listing string) bool {
	hooked, drops := false, false
	for _, l := range strings.Split(listing, "\n") {
		l = strings.TrimSpace(l)
		hooked = hooked || strings.Contains(l, "hook "+chain+" priority ")
		drops = drops || strings.HasSuffix(l, " drop")
	}
	return hooked && drops
}

// OpenGate ends the closure: the boot rule, then the gate, then the deadline timer (9 item 1, 10 step 9). It refuses until adopt.json holds
// the run's result, and it flushes that file's directory first: a result that a power cut could take back is not written yet, and a panel
// that was opened must never be brought back to the old side.
//
// A file that is finished by the open rule has its result too, even when another field of it does not read (a hand repair): DecideAdopt and
// hostlock call that run over, so refusing here would leave the way back failing for ever on what they call closed.
func (g AdoptGuard) OpenGate(ctx context.Context) error {
	f := g.State.Load()
	decided := f.Finished || (f.Exists && f.Problem == nil && f.State.Result != "")
	if !decided {
		return ErrAdoptUndecided
	}
	if err := g.at("flush adopt.json"); err != nil {
		return err
	}
	if err := flushDir(g.State.Dir); err != nil {
		return fmt.Errorf("flushing the directory of adopt.json: %w", err)
	}
	// The rule goes first: left behind, it would close the panel again at every boot.
	if err := g.removeFile("remove the boot rule", g.Paths.bootRuleFile()); err != nil {
		return err
	}
	if _, err := g.call(ctx, "reload systemd without the boot rule", "systemctl", "daemon-reload"); err != nil {
		return fmt.Errorf("systemctl daemon-reload failed: %w", err)
	}
	if err := g.deleteGate(ctx); err != nil {
		return err
	}
	return g.stopUnit(ctx, AdoptDeadlineUnit)
}

func (g AdoptGuard) deleteGate(ctx context.Context) error {
	if err := g.at("delete the gate"); err != nil {
		return err
	}
	cctx, cancel := context.WithTimeout(ctx, adoptCallLimit)
	defer cancel()
	if _, err := g.Run.RunStdin(cctx, strings.NewReader(AdoptGateDelete()), "nft", "-f", "-"); err != nil {
		return fmt.Errorf("removing the gate: %w", err)
	}
	out, err := g.call(ctx, "list the tables", "nft", "list", "tables")
	if err != nil {
		return fmt.Errorf("reading the tables back: %w", err)
	}
	for _, l := range strings.Split(string(out), "\n") {
		if strings.TrimSpace(l) == "table inet "+AdoptGateTable {
			return errors.New("hostops: the gate is still loaded after its removal")
		}
	}
	return nil
}

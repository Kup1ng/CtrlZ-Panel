package nodeadmin

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/netip"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"github.com/Kup1ng/CtrlZ-Shared/netclass"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

func addr(s string) netip.Addr { return netip.MustParseAddr(s) }

func TestParseAddrRefusesWhatTheDatabaseRefuses(t *testing.T) {
	for _, ok := range []string{"93.184.216.34", "2606:4700::1111", "10.0.0.5", "fd00::1"} {
		if _, err := ParseAddr(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	// The five forms that carry an IPv4 address, a zone, a prefix, text that is no address, and the empty string.
	for _, bad := range []string{
		"::ffff:93.184.216.34", "64:ff9b::5db8:d822", "::5db8:d822", "::1", "2002:5db8:d822::1", "2001:0:5db8:d822::1",
		"64:ff9b:1::5a0:3", "64:ff9b:1:ffff::1",
		"fe80::1%eth0", "93.184.216.34/32", "93.184.216.034", "example.com", "", " 93.184.216.34",
	} {
		if _, err := ParseAddr(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestCheckBindAndAdvertised(t *testing.T) {
	for _, s := range []string{"0.0.0.0", "::", "127.0.0.1", "224.0.0.1", "ff02::1"} {
		if CheckBind(addr(s)) == nil {
			t.Errorf("bind %s accepted", s)
		}
	}
	// The local-use NAT64 prefix is refused as a bind address as well, so the form says no and not the node later (S-r2-5).
	for _, s := range []string{"64:ff9b:1::5a0:3", "64:ff9b:1:ffff::1", "::ffff:10.0.0.1"} {
		if CheckBind(addr(s)) == nil {
			t.Errorf("bind %s accepted", s)
		}
	}
	if CheckBind(addr("10.1.2.3")) != nil {
		t.Error("a private bind address (1:1 NAT) was refused")
	}
	if err := CheckAdvertised(addr("93.184.216.34")); err != nil {
		t.Errorf("a public advertised address was refused: %v", err)
	}
	for _, s := range []string{"100.64.0.1", "169.254.1.1", "198.51.100.7", "203.0.113.9", "10.10.34.5"} {
		if CheckAdvertised(addr(s)) == nil {
			t.Errorf("advertised %s accepted", s)
		}
	}
	// Private space is the lab build's alone (SC 8a.7).
	if got := CheckAdvertised(addr("10.1.2.3")) == nil; got != netclass.AllowPrivatePairAddrs {
		t.Errorf("a private advertised address: accepted=%v, lab build=%v", got, netclass.AllowPrivatePairAddrs)
	}
	if CheckBind(netip.Addr{}) == nil {
		t.Error("the zero address was accepted")
	}
}

func TestAddrText(t *testing.T) {
	if got := AddrText(addr("2606:4700::1111")); got != "2606:4700::1111" {
		t.Errorf("v6 text %q", got)
	}
	if got := AddrText(netip.Addr{}); got != "" {
		t.Errorf("zero address text %q", got)
	}
}

// member makes a node row for the table tests.
func member(slot int, status, dns, proxy string) store.MemberNode {
	return store.MemberNode{ID: uuid.New(), Slot: slot, Status: status, SPKI: sha32(byte(slot)), DNSIP: dns, ProxyIP: proxy}
}

func sha32(b byte) []byte {
	h := sha256.Sum256([]byte{b})
	return h[:]
}

func TestTableOfNodesAndPairs(t *testing.T) {
	a := member(1, "active", "93.184.216.34", "93.184.216.134")
	b := member(2, "active", "93.184.216.35", "93.184.216.135")
	c := member(3, "pending", "93.184.216.36", "93.184.216.136")
	pair := store.MemberPair{ID: uuid.New(), Primary: a.ID, Fallback: b.ID}
	m := &Membership{Nodes: []store.MemberNode{a, b, c}, Pairs: []store.MemberPair{pair}, Global: pair.ID}

	pt := BuildTable(m, uuid.Nil)
	if len(pt.Nodes) != 2 || len(pt.Pairs) != 1 || string(pt.GlobalPairId) != string(pair.ID[:]) {
		t.Fatalf("table = %d nodes, %d pairs", len(pt.Nodes), len(pt.Pairs))
	}
	if err := ValidateTable(pt); err != nil {
		t.Fatalf("a good table is refused: %v", err)
	}
	// A pending node is in no table; counted as active it is, with its key.
	if pt := BuildTable(m, c.ID); len(pt.Nodes) != 3 || len(pt.Nodes[2].SpkiSha256) != 32 {
		t.Fatalf("the activated node is not in the table with its key: %v", pt.Nodes)
	}
	if err := CheckMembership(m, c.ID); err != nil {
		t.Fatalf("a third active node is refused: %v", err)
	}

	// A revoked node keeps its address in the table with an empty SPKI, so a new node that repeats it is refused
	// until the old row is removed (4.5).
	rev := member(3, "revoked", "93.184.216.36", "93.184.216.136")
	dup := member(4, "pending", "93.184.216.36", "93.184.216.137")
	m2 := &Membership{Nodes: []store.MemberNode{a, b, rev, dup}}
	err := CheckMembership(m2, dup.ID)
	var te *TableError
	if !errors.As(err, &te) || !strings.Contains(te.Reason, "duplicate dns_ip") {
		t.Fatalf("a repeated address: %v", err)
	}
	if pt := BuildTable(m2, uuid.Nil); len(pt.Nodes) != 3 || len(pt.Nodes[2].SpkiSha256) != 0 {
		t.Fatalf("a revoked node must stay in the table with an empty key: %v", pt.Nodes)
	}

	// A node with no proxy address would fail the compiler's table, so it is refused at the confirmation.
	noProxy := member(3, "pending", "93.184.216.36", "")
	if err := CheckMembership(&Membership{Nodes: []store.MemberNode{a, b, noProxy}}, noProxy.ID); err == nil {
		t.Error("a node with no proxy address was accepted")
	}
	// A node with no advertised address at all.
	noDNS := member(3, "pending", "", "93.184.216.136")
	if err := CheckMembership(&Membership{Nodes: []store.MemberNode{a, noDNS}}, noDNS.ID); err == nil {
		t.Error("a node with no dns address was accepted")
	}
	// A pair of which one node is out of the table is not carried, so the table stays valid.
	pr := store.MemberPair{ID: uuid.New(), Primary: a.ID, Fallback: c.ID}
	if pt := BuildTable(&Membership{Nodes: []store.MemberNode{a, b, c}, Pairs: []store.MemberPair{pr}, Global: pr.ID}, uuid.Nil); len(pt.Pairs) != 0 || len(pt.GlobalPairId) != 0 {
		t.Errorf("a pair with a pending node was carried: %v", pt)
	}
	// A node with two pair peers is refused (SC 8a.4: (A,B) beside (A,C)).
	p1 := store.MemberPair{ID: uuid.New(), Primary: a.ID, Fallback: b.ID}
	p2 := store.MemberPair{ID: uuid.New(), Primary: a.ID, Fallback: c.ID}
	if err := CheckMembership(&Membership{Nodes: []store.MemberNode{a, b, c}, Pairs: []store.MemberPair{p1, p2}}, c.ID); err == nil {
		t.Error("a node with two peers was accepted")
	}
}

// An active row with no 32-byte key is a table the compiler refuses and keeps the last one for, so the route
// refuses it too; a revoked row has an empty key by design.
func TestCheckMembershipRefusesAnActiveNodeWithoutAKey(t *testing.T) {
	a := member(1, "active", "93.184.216.34", "93.184.216.134")
	b := member(2, "active", "93.184.216.35", "93.184.216.135")
	var te *TableError
	for _, key := range [][]byte{nil, make([]byte, 31)} {
		keyless := b
		keyless.SPKI = key
		if err := CheckMembership(&Membership{Nodes: []store.MemberNode{a, keyless}}, uuid.Nil); !errors.As(err, &te) {
			t.Fatalf("an active node with a %d-byte key: %v", len(key), err)
		}
		pending := member(3, "pending", "93.184.216.36", "93.184.216.136")
		pending.SPKI = key
		if err := CheckMembership(&Membership{Nodes: []store.MemberNode{a, b, pending}}, pending.ID); !errors.As(err, &te) {
			t.Fatalf("an approved node with a %d-byte key: %v", len(key), err)
		}
	}
	revoked := member(3, "revoked", "93.184.216.36", "93.184.216.136")
	revoked.SPKI = nil
	if err := CheckMembership(&Membership{Nodes: []store.MemberNode{a, b, revoked}}, uuid.Nil); err != nil {
		t.Fatalf("a revoked node's empty key: %v", err)
	}
}

// ---------------------------------------------------------------------------------------------------
// The install command.

type bundleSet struct {
	public, bundles, trust fstest.MapFS
	script                 []byte
	rootJSON               []byte
	rootKeyIDs             []string
}

// writeBundle makes a root of three keys (two sign), a node bundle at each version in versions (the last one
// listed is signed with a key the root does not know when badLast is set) and the pin file.
func writeBundle(t *testing.T, now time.Time, versions []uint64, badLast bool) *bundleSet {
	t.Helper()
	var keys []*signv1.PublicKey
	var priv []ed25519.PrivateKey
	var ids [][]byte
	for i := 0; i < 3; i++ {
		pub, pk, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		id := manifest.KeyID(pub)
		keys = append(keys, &signv1.PublicKey{KeyId: id, Ed25519: pub})
		priv, ids = append(priv, pk), append(ids, id)
	}
	exp := now.Add(365 * 24 * time.Hour).Unix()
	root := &signv1.Root{Version: 1, ExpiresAt: exp, Keys: keys, Threshold: 2, RootKeyIds: ids,
		Roles: []*signv1.RoleGrant{{Role: signv1.Role_ROLE_BUNDLE, KeyIds: ids, Threshold: 2, ExpiresAt: exp}}}
	rj, err := protojson.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	pin := sha256.Sum256([]byte("hub key"))
	set := &bundleSet{
		public:   fstest.MapFS{"hub_tls.spki": {Data: []byte(base64.StdEncoding.EncodeToString(pin[:]) + "\n")}},
		bundles:  fstest.MapFS{},
		trust:    fstest.MapFS{"root.json": {Data: rj}},
		rootJSON: rj,
	}
	for _, id := range ids {
		set.rootKeyIDs = append(set.rootKeyIDs, hex.EncodeToString(id))
	}
	for n, v := range versions {
		script := []byte("#!/bin/sh\necho node " + string(rune('0'+v)) + "\n")
		m := &signv1.Manifest{Kind: signv1.Kind_KIND_NODE, Version: v, CreatedAt: now.Unix(), ExpiresAt: exp, MinVersion: 1}
		sum := sha256.Sum256(script)
		m.Files = []*signv1.FileEntry{{Path: nodeScriptPath, Sha256: sum[:], Size: uint64(len(script))}}
		payload, err := proto.Marshal(m)
		if err != nil {
			t.Fatal(err)
		}
		typ := manifest.ManifestPayloadType(signv1.Kind_KIND_NODE)
		env := &signv1.Envelope{PayloadType: typ, Payload: payload}
		signers := []int{0, 1}
		if badLast && n == len(versions)-1 {
			_, stranger, _ := ed25519.GenerateKey(rand.Reader)
			env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: ids[0], Sig: ed25519.Sign(stranger, manifest.SigningInput(typ, payload))})
			signers = nil
		}
		for _, i := range signers {
			env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: ids[i], Sig: ed25519.Sign(priv[i], manifest.SigningInput(typ, payload))})
		}
		ej, err := protojson.Marshal(env)
		if err != nil {
			t.Fatal(err)
		}
		set.bundles["node/"+string(rune('0'+v))+"/manifest.json"] = &fstest.MapFile{Data: ej}
		set.script = script
	}
	return set
}

func installer(t *testing.T, s *bundleSet, deny ...string) *Installer {
	t.Helper()
	i, err := NewInstaller(InstallConfig{HubHost: "203.0.113.5, hub.example.test", Public: s.public, Bundles: s.bundles, Trust: s.trust, DenyRootKeys: deny})
	if err != nil {
		t.Fatal(err)
	}
	return i
}

var testAddrs = EnrollAddrs{DNSBind: addr("10.0.0.5"), DNSAdv: addr("93.184.216.34"), ProxyBind: addr("10.0.0.6"), ProxyAdv: addr("93.184.216.134")}

func TestInstallCommandIsTheOneOfTheSpec(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1, 2}, false)
	cmd, err := installer(t, s).Command("TOKEN-43-CHARS", testAddrs, now)
	if err != nil {
		t.Fatal(err)
	}
	pin := strings.TrimSpace(string(s.public["hub_tls.spki"].Data))
	script := sha256.Sum256(s.script)
	root := sha256.Sum256(s.rootJSON)
	want := " curl -k --pinnedpubkey sha256//" + pin + " -o /tmp/ctrlz-node.sh https://203.0.113.5:9443/install/node.sh" +
		" && echo '" + hex.EncodeToString(script[:]) + "  /tmp/ctrlz-node.sh' | sha256sum -c" +
		" && printf %s 'TOKEN-43-CHARS' | sudo sh /tmp/ctrlz-node.sh --hub 203.0.113.5 --pin sha256//" + pin +
		" --token-stdin --root " + hex.EncodeToString(root[:]) +
		" --dns-bind-ip 10.0.0.5 --dns-advertised-ip 93.184.216.34 --proxy-bind-ip 10.0.0.6 --proxy-advertised-ip 93.184.216.134"
	if cmd != want {
		t.Errorf("command\n got %q\nwant %q", cmd, want)
	}
	if !strings.HasPrefix(cmd, " ") {
		t.Error("the line must start with a space so the shell keeps it out of its history")
	}
}

func TestInstallCommandNeedsEveryFile(t *testing.T) {
	now := time.Now()
	good := writeBundle(t, now, []uint64{1}, false)
	for name, mutate := range map[string]func(*bundleSet){
		"no pin file":      func(s *bundleSet) { delete(s.public, "hub_tls.spki") },
		"a pin of 5 bytes": func(s *bundleSet) { s.public["hub_tls.spki"] = &fstest.MapFile{Data: []byte("AAAA\n")} },
		"no root":          func(s *bundleSet) { delete(s.trust, "root.json") },
		"root not json":    func(s *bundleSet) { s.trust["root.json"] = &fstest.MapFile{Data: []byte("{")} },
		"no bundle":        func(s *bundleSet) { delete(s.bundles, "node/1/manifest.json") },
	} {
		s := writeBundle(t, now, []uint64{1}, false)
		_ = good
		mutate(s)
		if _, err := installer(t, s).Command("T", testAddrs, now); !errors.Is(err, ErrNoInstall) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// An expired manifest is no bundle.
	s := writeBundle(t, now, []uint64{1}, false)
	if _, err := installer(t, s).Command("T", testAddrs, now.Add(400*24*time.Hour)); !errors.Is(err, ErrNoInstall) {
		t.Errorf("an expired bundle: %v", err)
	}
}

func TestInstallCommandSkipsABundleThatDoesNotVerify(t *testing.T) {
	now := time.Now()
	// Version 2 is signed by a key outside the root: the hub does not serve it, so the command names version 1.
	s := writeBundle(t, now, []uint64{1, 2}, true)
	cmd, err := installer(t, s).Command("T", testAddrs, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "echo '") || strings.Contains(cmd, "'  /tmp") {
		t.Errorf("command %q", cmd)
	}
}

func TestInstallCommandRefusesAProductionRootWithATestKey(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1}, false)
	if _, err := installer(t, s, s.rootKeyIDs[1]).Command("T", testAddrs, now); !errors.Is(err, ErrNoInstall) {
		t.Errorf("a root with a denied key: %v", err)
	}
}

func TestNewInstallerChecksTheHost(t *testing.T) {
	s := writeBundle(t, time.Now(), []uint64{1}, false)
	for _, bad := range []string{"", " ", "a b", "host;rm", "ho'st", "$(x)"} {
		if _, err := NewInstaller(InstallConfig{HubHost: bad, Public: s.public, Bundles: s.bundles, Trust: s.trust}); err == nil {
			t.Errorf("host %q accepted", bad)
		}
	}
	i, err := NewInstaller(InstallConfig{HubHost: "2606:4700::1111", Public: s.public, Bundles: s.bundles, Trust: s.trust})
	if err != nil {
		t.Fatal(err)
	}
	cmd, err := i.Command("T", testAddrs, time.Now())
	if err != nil || !strings.Contains(cmd, "https://[2606:4700::1111]:9443/") || !strings.Contains(cmd, "--hub [2606:4700::1111] ") {
		t.Errorf("an IPv6 host must be in brackets: %v %q", err, cmd)
	}
}

// The install command of a node with a FREE_IP carries both free flags after the proxy ones, and one half alone carries neither (the script
// refuses one without the other, so the command never offers it).
func TestInstallCommandCarriesTheFreePairBothOrNeither(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1, 2}, false)
	inst := installer(t, s)
	with := testAddrs
	with.FreeBind, with.FreeAdv = addr("10.0.0.7"), addr("93.184.216.200")
	cmd, err := inst.Command("TOKEN-43-CHARS", with, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(cmd, " --proxy-advertised-ip 93.184.216.134 --free-bind-ip 10.0.0.7 --free-advertised-ip 93.184.216.200") {
		t.Errorf("the free flags are not at the end: %q", cmd)
	}
	half := testAddrs
	half.FreeBind = addr("10.0.0.7")
	if cmd, err = inst.Command("TOKEN-43-CHARS", half, now); err != nil || strings.Contains(cmd, "--free-") {
		t.Errorf("one free address alone went into the command: %v %q", err, cmd)
	}
}

// CheckFreePair is the rule of the node's own validator applied at the route.
func TestCheckFreePair(t *testing.T) {
	d, p := []netip.Addr{addr("10.0.0.5"), addr("93.184.216.34")}, []netip.Addr{addr("10.0.0.6"), addr("93.184.216.134")}
	for _, c := range []struct {
		name          string
		bind, adv     string
		wantErrAddrOK bool
	}{
		{"no pair", "", "", true},
		{"a pair", "10.0.0.7", "93.184.216.200", true},
		{"a pair on the other family", "fd00::7", "2001:4860:4860::8888", true},
		{"bind without advertised", "10.0.0.7", "", false},
		{"advertised without bind", "", "93.184.216.200", false},
		{"the dns bind address", "10.0.0.5", "93.184.216.200", false},
		{"the proxy bind address", "10.0.0.6", "93.184.216.200", false},
		{"the dns advertised address", "10.0.0.7", "93.184.216.34", false},
		{"the proxy advertised address", "10.0.0.7", "93.184.216.134", false},
		{"a wildcard bind", "0.0.0.0", "93.184.216.200", false},
		{"a private advertised address", "10.0.0.7", "192.168.1.9", netclass.AllowPrivatePairAddrs},
		{"an embedded form", "10.0.0.7", "::ffff:93.184.216.200", false},
	} {
		var b, a netip.Addr
		if c.bind != "" {
			b = addr(c.bind)
		}
		if c.adv != "" {
			a = addr(c.adv)
		}
		if got := CheckFreePair(b, a, d[0], d[1], p[0], p[1]) == nil; got != c.wantErrAddrOK {
			t.Errorf("%s: accepted %v, want %v", c.name, got, c.wantErrAddrOK)
		}
	}
}

// O2b-r1-3: the --root of the command is the trust anchor of the new node, so it is the hash of the root in the trust directory and never
// of a root.json in the bundles directory, which the worker writes (p6-ops 3.3).
//
// Fails if: the root is read from Bundles (the command carries the forged root's hash, and the forged bundle's script).
func TestInstallCommandTakesTheRootFromTheTrustDirectoryOnly(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1}, false)
	forged := writeBundle(t, now, []uint64{1}, false)
	s.bundles["root.json"] = forged.trust["root.json"]
	for k, v := range forged.bundles {
		s.bundles[k] = v // a bundle the forged root signs
	}
	cmd, err := installer(t, s).Command("TOKEN-43-CHARS", testAddrs, now)
	if err == nil {
		// The bundle in the directory is the forged root's, which the genuine root does not verify, so no command is made at all.
		root := sha256.Sum256(forged.rootJSON)
		if strings.Contains(cmd, hex.EncodeToString(root[:])) {
			t.Fatal("the command carries the hash of the root.json of the bundles directory")
		}
		t.Fatalf("a command was made from a bundle the trusted root does not verify: %q", cmd)
	}
	if !errors.Is(err, ErrNoInstall) {
		t.Fatalf("err = %v", err)
	}
	// With the trust directory empty there is no root, though the bundles directory holds one.
	delete(s.trust, "root.json")
	if _, err := installer(t, s).Command("TOKEN-43-CHARS", testAddrs, now); !errors.Is(err, ErrNoInstall) {
		t.Fatalf("a root was read from the bundles directory: %v", err)
	}
}

// O2b-r2-1: the worker writes the bundles directory, so scriptHash tries at most maxCandidates version directories, highest first.
//
// Fails if: scriptHash verifies every directory (version 1 is found below eight garbage ones).
func TestInstallCommandTriesAtMostMaxCandidatesDirectories(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1}, false)
	for v := 2; v < 2+maxCandidates-1; v++ {
		s.bundles["node/"+strconv.Itoa(v)+"/manifest.json"] = &fstest.MapFile{Data: []byte(`{"payloadType":"x"}`)}
	}
	if _, err := installer(t, s).Command("T", testAddrs, now); err != nil {
		t.Fatalf("version 1 is the last candidate and must be reached: %v", err)
	}
	s.bundles["node/"+strconv.Itoa(2+maxCandidates-1)+"/manifest.json"] = &fstest.MapFile{Data: []byte(`{"payloadType":"x"}`)}
	if _, err := installer(t, s).Command("T", testAddrs, now); !errors.Is(err, ErrNoInstall) {
		t.Fatalf("a ninth candidate was tried: %v", err)
	}
}

// p6-ops 6.2 item 10: the install command names the newest node bundle that verifies at or above the node version of versions.json, a file in the
// root-owned trust directory. A bundle below it, or none at all, is ErrNoNodeBundle (which is also ErrNoInstall, so older callers still refuse).
func TestInstallCommandHonoursTheNodeFloorOfVersionsJSON(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1, 2}, false)
	s.trust["versions.json"] = &fstest.MapFile{Data: []byte(`{"node": 2, "panel": 7, "reboot_required": false}`)}
	cmd, err := installer(t, s).Command("T", testAddrs, now)
	if err != nil {
		t.Fatalf("floor 2 with version 2 present: %v", err)
	}
	if !strings.Contains(cmd, hex.EncodeToString(sha256Of(s.script))) {
		t.Errorf("the command does not name version 2's script: %q", cmd)
	}
	s.trust["versions.json"] = &fstest.MapFile{Data: []byte(`{"node": 3}`)}
	if _, err := installer(t, s).Command("T", testAddrs, now); !errors.Is(err, ErrNoNodeBundle) || !errors.Is(err, ErrNoInstall) {
		t.Errorf("floor 3 with versions 1 and 2: err = %v", err)
	}
	// The worker owns the bundle tree: with no bundle in it at all the answer is the same, and it is not a missing volume.
	empty := writeBundle(t, now, nil, false)
	if _, err := installer(t, empty).Command("T", testAddrs, now); !errors.Is(err, ErrNoNodeBundle) {
		t.Errorf("an empty tree: err = %v", err)
	}
}

func TestNodeFloorFileIsReadStrictly(t *testing.T) {
	now := time.Now()
	for name, data := range map[string]string{"not json": `{`, "a negative floor": `{"node": -1}`, "a text floor": `{"node": "2"}`} {
		s := writeBundle(t, now, []uint64{1}, false)
		s.trust["versions.json"] = &fstest.MapFile{Data: []byte(data)}
		err := func() error { _, err := installer(t, s).Command("T", testAddrs, now); return err }()
		if !errors.Is(err, ErrNoInstall) || errors.Is(err, ErrNoNodeBundle) {
			t.Errorf("%s: err = %v, want ErrNoInstall and not ErrNoNodeBundle (a guessed floor would be the one wrong answer)", name, err)
		}
	}
	// No file is no floor: a host installed before versions.json existed keeps working.
	s := writeBundle(t, now, []uint64{1}, false)
	if _, err := installer(t, s).Command("T", testAddrs, now); err != nil {
		t.Errorf("no versions.json: %v", err)
	}
}

func sha256Of(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

// denyReadDir is a bundle tree whose directories cannot be listed: a wrong owner or a bad mount, which an import cannot fix.
type denyReadDir struct{ fs.FS }

func (denyReadDir) ReadDir(string) ([]fs.DirEntry, error) { return nil, fs.ErrPermission }

// O13-r1-8: a listing that fails for a reason other than a missing directory is the deployment's fault (ErrNoInstall, 503) and not "import a
// node bundle".
//
// Fails if: scriptHash answers ErrNoNodeBundle for every ReadDir failure.
func TestInstallCommandAFaultOfTheBundleTreeIsNotNoNodeBundle(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1}, false)
	i, err := NewInstaller(InstallConfig{HubHost: "203.0.113.5, hub.example.test", Public: s.public, Bundles: denyReadDir{s.bundles}, Trust: s.trust})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := i.Command("T", testAddrs, now); !errors.Is(err, ErrNoInstall) || errors.Is(err, ErrNoNodeBundle) {
		t.Fatalf("err = %v, want ErrNoInstall and not ErrNoNodeBundle", err)
	}
}

// --fleet-dns-ips is the last option of the command, one entry per address in one form, in a fixed order, and absent when the fleet is
// empty: node.sh accepts the option and no empty value of it, and an unknown or empty one must never reach a root shell.
func TestInstallCommandCarriesTheFleet(t *testing.T) {
	now := time.Now()
	s := writeBundle(t, now, []uint64{1, 2}, false)
	inst := installer(t, s)

	none, err := inst.Command("TOKEN-43-CHARS", testAddrs, now)
	if err != nil || strings.Contains(none, "fleet") {
		t.Fatalf("a first node has no fleet and no option: %v %q", err, none)
	}

	with := testAddrs
	with.FreeBind, with.FreeAdv = addr("10.0.0.7"), addr("93.184.216.200")
	// Out of order, a repeat, an invalid (zero) address, an IPv4-mapped form and an IPv6 address.
	with.Fleet = []netip.Addr{addr("93.184.216.9"), addr("2606:4700::1111"), {}, addr("93.184.216.2"), addr("::ffff:93.184.216.9"), addr("93.184.216.2")}
	cmd, err := inst.Command("TOKEN-43-CHARS", with, now)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasSuffix(cmd, " --free-advertised-ip 93.184.216.200 --fleet-dns-ips 2606:4700::1111,93.184.216.2,93.184.216.9") {
		t.Errorf("fleet option after the free pair, sorted, each once: %q", cmd)
	}
	if strings.Count(cmd, "--fleet-dns-ips") != 1 {
		t.Errorf("the option is given once: %q", cmd)
	}

	// Only invalid entries leave no option at all (never an empty value).
	empty := testAddrs
	empty.Fleet = []netip.Addr{{}}
	if cmd, err = inst.Command("TOKEN-43-CHARS", empty, now); err != nil || strings.Contains(cmd, "fleet") {
		t.Errorf("a list with no valid address left an option: %v %q", err, cmd)
	}
}

// The value holds only what node.sh and server.sh accept (0-9 a-f A-F : . and the comma), so nothing of it is shell syntax.
func TestFleetListUsesTheScriptsAlphabet(t *testing.T) {
	got := fleetList([]netip.Addr{addr("2001:db8::ABCD"), addr("198.51.100.7")})
	if got != "198.51.100.7,2001:db8::abcd" {
		t.Fatalf("fleet list %q", got)
	}
	for _, c := range got {
		if !strings.ContainsRune("0123456789abcdefABCDEF:.,", c) {
			t.Errorf("character %q is outside the script's alphabet", c)
		}
	}
}

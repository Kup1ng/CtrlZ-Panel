//go:build linux

package hostcli

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// ---- rotate policy (p7-admin-ops 10.6) ----------------------------------------------

// rotBox is a root box whose nodes are what the test says: the seam of `ctrlz-admin trust --json`.
type rotBox struct {
	*rootBox
	rows []trust.NodeRoot
}

func newRotBox(t *testing.T) *rotBox {
	r := &rotBox{rootBox: newRootBox(t)}
	r.nodes = func() ([]trust.NodeRoot, error) { return r.rows, nil }
	return r
}

func ver(n uint64) *uint64 { return &n }

// node is a node row that reports root version v (0: reports none).
func node(name, status string, v uint64) trust.NodeRoot {
	n := trust.NodeRoot{NodeID: "00000000-0000-0000-0000-00000000000" + name[len(name)-1:], Name: name, Status: status}
	if v != 0 {
		n.RootVersion = ver(v)
	}
	return n
}

func (r *rotBox) secret(name string) []byte { return read(r.t, filepath.Join(r.secrets, name)) }

// pubOf is the public half of a key file of the secrets directory, derived from the private half.
func (r *rotBox) pubOf(name string) ed25519.PublicKey {
	priv, err := trust.ParsePrivate(r.secret(name))
	if err != nil {
		r.t.Fatal(err)
	}
	return trust.PublicOf(priv)
}

// install makes the next root with the given policy keys, signed by two root keys, and installs it; the box's idea of the current
// root follows the disk, so a second call makes version 3.
func (r *rotBox) install(policy ...ed25519.PublicKey) int {
	r.t.Helper()
	cur, err := trust.ReadRootFile(filepath.Join(r.trustDir, trust.RootFile))
	if err != nil {
		r.t.Fatal(err)
	}
	r.current = cur
	file := r.rotation(trust.RotateInput{PolicyPubs: policy})
	return r.run(true, "root", "install", "--yes", file)
}

// snapshot is every file of the secrets directory by name, for "nothing was changed".
func (r *rotBox) snapshot() map[string]string {
	out := map[string]string{}
	ents, err := os.ReadDir(r.secrets)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, e := range ents {
		out[e.Name()] = string(r.secret(e.Name()))
	}
	return out
}

func sameFiles(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func TestRotatePolicyMakesAPendingKeyBesideTheLiveOne(t *testing.T) {
	r := newRotBox(t)
	live := r.secret("policy_key")
	if c := r.run(false, "rotate", "policy", "--out", r.out); c != 0 {
		t.Fatalf("exit %d: %s", c, r.stderr.String())
	}
	if !bytes.Equal(live, r.secret("policy_key")) {
		t.Fatalf("the live key changed: nothing may sign with the new key before the cutover")
	}
	next := r.pubOf("policy_key.next")
	if next.Equal(r.pubOf("policy_key")) {
		t.Fatalf("the pending key is the live one")
	}
	for _, p := range []string{filepath.Join(r.secrets, "policy_key.next_pub"), filepath.Join(r.out, "policy_key_next_pub")} {
		pub, err := trust.ParsePublic(read(t, p))
		if err != nil || !pub.Equal(next) {
			t.Errorf("%s is not the pending key's public half: %v", p, err)
		}
	}
	pem, _ := trust.MarshalPublic(next)
	if !strings.Contains(r.stdout.String(), string(pem)) || !strings.Contains(r.stdout.String(), trust.KeyIDHex(next)) {
		t.Errorf("the public half and its id are not on the screen: %q", r.stdout.String())
	}
	// The private halves never reach the terminal: the output is held to the bytes of both files, not to a word.
	for _, f := range []string{"policy_key", "policy_key.next"} {
		body := strings.TrimSpace(string(r.secret(f)))
		if strings.Contains(r.stdout.String()+r.stderr.String(), body) || strings.Contains(r.stdout.String()+r.stderr.String(), "PRIVATE") {
			t.Errorf("%s reached the terminal", f)
		}
	}
	// A second run shows the same key and makes no other.
	before := r.secret("policy_key.next")
	if c := r.run(false, "rotate", "policy"); c != 0 || !bytes.Equal(before, r.secret("policy_key.next")) {
		t.Errorf("a second run: exit %d, key changed %v", c, !bytes.Equal(before, r.secret("policy_key.next")))
	}
	if !strings.Contains(r.stdout.String(), "kept the pending") {
		t.Errorf("the second run does not say it kept the key: %q", r.stdout.String())
	}
}

func TestRotatePolicyBeginRefusesWithoutAKeyOrDuringARestore(t *testing.T) {
	b := newBox(t) // no keys made
	if c := b.run(false, "rotate", "policy"); c != ExitFailed || exists(filepath.Join(b.secrets, "policy_key.next")) {
		t.Errorf("no live key: exit %d, a pending key exists %v", c, exists(filepath.Join(b.secrets, "policy_key.next")))
	}
	r := newRotBox(t)
	if err := os.WriteFile(r.restore, []byte(`{"started_at":"x"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := r.run(false, "rotate", "policy"); c != ExitRestore || exists(filepath.Join(r.secrets, "policy_key.next")) {
		t.Errorf("a restore is open: exit %d", c)
	}
}

func TestRotatePolicyUsage(t *testing.T) {
	r := newRotBox(t)
	for _, args := range [][]string{
		{"rotate"}, {"rotate", "backup-sign", "extra"}, {"rotate", "policy", "extra"}, {"rotate", "policy", "--yes"},
		{"rotate", "policy", "--status", "--cutover"}, {"rotate", "policy", "--cutover", "--out", r.out}, {"rotate", "policy", "--nope"},
	} {
		if c := r.run(true, args...); c != ExitUsage {
			t.Errorf("%v: exit %d, want %d", args, c, ExitUsage)
		}
	}
	if exists(filepath.Join(r.secrets, "policy_key.next")) || len(r.recreated) != 0 {
		t.Errorf("a usage error changed the host")
	}
}

// The whole rotation of 10.6: the new key, a root that names both, the nodes catching up, the cutover, and the root that drops the old key.
func TestRotatePolicyRunsTheWholeRotationInOrder(t *testing.T) {
	r := newRotBox(t)
	oldRaw := r.secret("policy_key")
	oldPub := r.pubOf("policy_key")
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	newPub := r.pubOf("policy_key.next")
	newRaw := r.secret("policy_key.next")

	// 1. A root that names only the old key says nothing of the new one: the cutover is refused before it looks at a node.
	r.rows = []trust.NodeRoot{node("n1", "active", 1)}
	before := r.snapshot()
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitFailed || !strings.Contains(r.stderr.String(), "does not name the pending key") {
		t.Fatalf("a root that does not name the new key: exit %d, %q", c, r.stderr.String())
	}
	if !sameFiles(before, r.snapshot()) || len(r.recreated) != 0 {
		t.Fatalf("a refused cutover changed the host")
	}

	// 2. Root version 2 names both. The nodes still hold 1, one reports nothing, one has no heartbeat yet, one is revoked.
	if c := r.install(oldPub, newPub); c != 0 {
		t.Fatalf("installing the root that names both: exit %d, %q", c, r.stderr.String())
	}
	r.recreated = nil
	r.rows = []trust.NodeRoot{node("n1", "active", 1), node("n2", "active", 0), node("n3", "pending", 0), node("n4", "revoked", 1), node("n5", "active", 2)}
	before = r.snapshot()
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitNotReady {
		t.Fatalf("nodes behind: exit %d, %q", c, r.stderr.String())
	}
	out := r.stdout.String()
	for _, want := range []string{`"n1"`, `"n2"`, `"n3"`} {
		if !strings.Contains(out, want) {
			t.Errorf("the output does not name %s as behind: %q", want, out)
		}
	}
	for _, not := range []string{`"n4"`, `"n5"`} {
		if strings.Contains(out, not) {
			t.Errorf("the output names %s, which is revoked or already at version 2: %q", not, out)
		}
	}
	if !sameFiles(before, r.snapshot()) || len(r.recreated) != 0 {
		t.Fatalf("a refused cutover changed the host")
	}
	// --status says the same and changes nothing.
	if c := r.run(true, "rotate", "policy", "--status"); c != ExitNotReady || !sameFiles(before, r.snapshot()) {
		t.Errorf("--status with nodes behind: exit %d", c)
	}

	// 3. Every node that is not revoked holds version 2. An answer of "no" changes nothing, an answer of "yes" does the cutover.
	r.rows = []trust.NodeRoot{node("n1", "active", 2), node("n2", "draining", 7), node("n4", "revoked", 1)}
	if c := r.run(true, "rotate", "policy", "--status"); c != 0 {
		t.Errorf("--status when ready: exit %d, %q", c, r.stdout.String())
	}
	r.stdin = "no\n"
	if c := r.run(true, "rotate", "policy", "--cutover"); c != ExitNoConfirm || !sameFiles(before, r.snapshot()) || len(r.recreated) != 0 {
		t.Fatalf("not confirmed: exit %d", c)
	}
	// The audit note comes first: with the admin container down nothing is changed (rule console-state-change-is-audited, P7B6-r1-6).
	r.stdin, r.failNote = "y\n", true
	if c := r.run(true, "rotate", "policy", "--cutover"); c != ExitFailed || !sameFiles(before, r.snapshot()) || len(r.recreated) != 0 || !strings.Contains(r.stderr.String(), "audit note") {
		t.Fatalf("the note could not be written: exit %d, %q", c, r.stderr.String())
	}
	r.failNote = false
	r.stdin = "y\n"
	if c := r.run(true, "rotate", "policy", "--cutover"); c != 0 {
		t.Fatalf("cutover: exit %d, %q %q", c, r.stdout.String(), r.stderr.String())
	}
	if !bytes.Equal(r.secret("policy_key"), newRaw) {
		t.Errorf("policy_key is not the new key")
	}
	if !r.pubOf("policy_key").Equal(newPub) {
		t.Errorf("policy_key is not the new key")
	}
	if pub, err := trust.ParsePublic(r.secret("policy_key_pub")); err != nil || !pub.Equal(newPub) {
		t.Errorf("policy_key_pub does not follow the key: %v", err)
	}
	oldCopy := "policy_key." + trust.KeyIDHex(oldPub) + ".old"
	if !bytes.Equal(r.secret(oldCopy), oldRaw) {
		t.Errorf("the old key is not kept as %s", oldCopy)
	}
	if st, _ := os.Stat(filepath.Join(r.secrets, oldCopy)); st == nil || st.Mode().Perm() != 0o400 {
		t.Errorf("the old key's copy is readable by more than root")
	}
	if exists(filepath.Join(r.secrets, "policy_key.next")) || exists(filepath.Join(r.secrets, "policy_key.next_pub")) {
		t.Errorf("the pending files remain after a finished cutover")
	}
	if len(r.notes.calls) == 0 || strings.Join(r.notes.calls[len(r.notes.calls)-1][1:], " ") != "admin audit-note key.policy_rotated" {
		t.Errorf("the cutover wrote no policy rotation note: %q", r.notes.calls)
	}
	if len(r.recreated) != 1 || strings.Join(r.recreated[0], ",") != "hub" {
		t.Errorf("only the hub holds policy_key; recreated %v", r.recreated)
	}
	if !strings.Contains(r.stdout.String(), oldCopy) {
		t.Errorf("the output does not tell the operator which old key to delete: %q", r.stdout.String())
	}
	if strings.Contains(r.stdout.String()+r.stderr.String(), "PRIVATE") {
		t.Errorf("a key reached the terminal")
	}
	// The installed root still names the old key: the rotation is not over, and --status must say so (10.6 step 3).
	if c := r.run(true, "rotate", "policy", "--status"); c != ExitNotReady || !strings.Contains(r.stdout.String(), "still trusts retired policy key "+trust.KeyIDHex(oldPub)) {
		t.Errorf("--status after the cutover while the root names the old key: exit %d, %q", c, r.stdout.String())
	}
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitFailed {
		t.Errorf("a second cutover with nothing pending: exit %d", c)
	}

	// 4. The following root. One that names the old key alone is refused (the host signs with the new one now); the one that names
	// the new key alone is the end of the rotation.
	if c := r.install(oldPub); c != ExitFailed {
		t.Errorf("a root without the key the hub signs with: exit %d", c)
	}
	if c := r.install(newPub); c != 0 {
		t.Errorf("the following root with the new key alone: exit %d, %q", c, r.stderr.String())
	}
	if c := r.run(true, "rotate", "policy", "--status"); c != 0 || !strings.Contains(r.stdout.String(), "no rotation is pending") {
		t.Errorf("--status after the root that drops the old key: exit %d, %q", c, r.stdout.String())
	}
}

// A cutover that stopped after policy_key was replaced is finished whatever the nodes report now: a new node enrolled in between
// must not make the run answer 5 with "nothing was changed" while policy_key is the new key already.
func TestRotatePolicyHalfDoneCutoverIgnoresTheNodeGate(t *testing.T) {
	r := newRotBox(t)
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	if c := r.install(r.pubOf("policy_key"), r.pubOf("policy_key.next")); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.rows = []trust.NodeRoot{node("n1", "active", 2)}
	r.recreateErr = errors.New("compose failed")
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitPartial {
		t.Fatalf("a hub that was not restarted: exit %d", c)
	}
	r.rows = []trust.NodeRoot{node("n1", "active", 2), node("n2", "pending", 0)}
	r.recreateErr, r.recreated = nil, nil
	r.stdout.Reset()
	if c := r.run(true, "rotate", "policy", "--cutover"); c != 0 || strings.Contains(r.stdout.String(), "nothing was changed") {
		t.Fatalf("finishing with a node behind: exit %d, %q %q", c, r.stdout.String(), r.stderr.String())
	}
	if len(r.recreated) != 1 || exists(filepath.Join(r.secrets, "policy_key.next")) {
		t.Errorf("the hub was not restarted or the pending key remains: %v", r.recreated)
	}
}

// The pending pair goes public half first. A stop between the two removals must leave policy_key.next (the mark the next run
// finishes from), never a lone policy_key.next_pub. The second removal is made to fail by a non-empty directory under its name.
func TestRotatePolicyCutoverKeepsThePendingPrivateKeyWhenTheSecondRemovalFails(t *testing.T) {
	r := newRotBox(t)
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	if c := r.install(r.pubOf("policy_key"), r.pubOf("policy_key.next")); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.rows = []trust.NodeRoot{node("n1", "active", 2)}
	blocked := filepath.Join(r.secrets, "policy_key.next_pub")
	if err := os.Remove(blocked); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(blocked, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(blocked, "x"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitPartial {
		t.Fatalf("a removal that fails: exit %d, %q", c, r.stderr.String())
	}
	if !exists(filepath.Join(r.secrets, "policy_key.next")) {
		t.Errorf("policy_key.next was removed before policy_key.next_pub: a stop here leaves a lone public half")
	}
}

func TestRotatePolicyCutoverFailsClosedWhenTheNodesCannotBeRead(t *testing.T) {
	r := newRotBox(t)
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	if c := r.install(r.pubOf("policy_key"), r.pubOf("policy_key.next")); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.recreated = nil
	before := r.snapshot()
	r.nodes = func() ([]trust.NodeRoot, error) { return nil, errors.New("the admin container is down") }
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitFailed || !sameFiles(before, r.snapshot()) || len(r.recreated) != 0 {
		t.Errorf("an unreadable node list: exit %d", c)
	}
	// An empty list is a list; a nil one is what a failed read looks like, and the default reader refuses it (see nodeRoots).
	r.nodes = func() ([]trust.NodeRoot, error) { return []trust.NodeRoot{}, nil }
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != 0 {
		t.Errorf("a panel with no node: exit %d, %q", c, r.stderr.String())
	}
}

// A stop between the move of the key and the restart of the hub is finished by running the cutover again, and a begin does not
// start another rotation over it.
func TestRotatePolicyCutoverIsSafeToRunAgain(t *testing.T) {
	r := newRotBox(t)
	oldRaw := r.secret("policy_key")
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	newRaw := r.secret("policy_key.next")
	if c := r.install(r.pubOf("policy_key"), r.pubOf("policy_key.next")); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.recreated = nil
	r.rows = []trust.NodeRoot{node("n1", "active", 2)}

	r.recreateErr = errors.New("compose failed")
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitPartial {
		t.Fatalf("a hub that was not restarted: exit %d", c)
	}
	if !bytes.Equal(r.secret("policy_key"), newRaw) || !exists(filepath.Join(r.secrets, "policy_key.next")) {
		t.Fatalf("the key is in place and the pending files stay until the hub has restarted")
	}
	if c := r.run(false, "rotate", "policy"); c == 0 || !strings.Contains(r.stderr.String(), "--cutover") {
		t.Errorf("a begin over a half-done cutover: exit %d, %q", c, r.stderr.String())
	}
	if c := r.run(true, "rotate", "policy", "--status"); c != ExitNotReady || !strings.Contains(r.stdout.String(), "stopped half way") {
		t.Errorf("--status of a half-done cutover: exit %d, %q", c, r.stdout.String())
	}

	r.recreateErr, r.recreated = nil, nil
	r.stdin = "" // a half-done run asks nothing: the question was answered by the run that started it
	if c := r.run(true, "rotate", "policy", "--cutover"); c != 0 {
		t.Fatalf("finishing: exit %d, %q", c, r.stderr.String())
	}
	if len(r.recreated) != 1 || strings.Join(r.recreated[0], ",") != "hub" || exists(filepath.Join(r.secrets, "policy_key.next")) {
		t.Errorf("the second run did not restart the hub and clear the pending key: %v", r.recreated)
	}
	if !bytes.Equal(r.secret("policy_key"), newRaw) {
		t.Errorf("policy_key changed again")
	}
	copies, _ := filepath.Glob(filepath.Join(r.secrets, "policy_key.*.old"))
	if len(copies) != 1 || !bytes.Equal(read(t, copies[0]), oldRaw) {
		t.Errorf("the old key's copy: %v", copies)
	}
	if !strings.Contains(r.stdout.String(), filepath.Base(copies[0])) {
		t.Errorf("the finishing run does not name the old key to delete: %q", r.stdout.String())
	}
}

// A cutover that stopped between the two renames leaves policy_key new and policy_key_pub old. Running it again must repair the
// public half (10.6 point 4), and a run that finds only a pending private key (a stop between the two removals) finishes it
// (the order of the removals has its own test).
func TestRotatePolicyCutoverRepairsAStalePublicHalfAndFinishesFromALonePendingKey(t *testing.T) {
	r := newRotBox(t)
	oldPub := r.pubOf("policy_key")
	oldPubPEM := r.secret("policy_key_pub")
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	newPub := r.pubOf("policy_key.next")
	if c := r.install(oldPub, newPub); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.rows = []trust.NodeRoot{node("n1", "active", 2)}
	r.recreateErr = errors.New("compose failed")
	if c := r.run(true, "rotate", "policy", "--cutover", "--yes"); c != ExitPartial {
		t.Fatalf("a hub that was not restarted: exit %d", c)
	}
	// The stop between the renames: the live key is the new one, the public file is the old one again.
	if err := trust.Replace(filepath.Join(r.secrets, "policy_key_pub"), oldPubPEM, 0o444); err != nil {
		t.Fatal(err)
	}
	r.recreateErr, r.recreated = nil, nil
	r.stdout.Reset()
	if c := r.run(true, "rotate", "policy", "--cutover"); c != 0 {
		t.Fatalf("finishing: exit %d, %q", c, r.stderr.String())
	}
	if pub, err := trust.ParsePublic(r.secret("policy_key_pub")); err != nil || !pub.Equal(newPub) {
		t.Fatalf("policy_key_pub still names the old key after the cutover was run again: %v", err)
	}
	if newPEM, _ := trust.MarshalPublic(newPub); !strings.Contains(r.stdout.String(), string(newPEM)) {
		t.Errorf("the finished cutover does not print the new public half: %q", r.stdout.String())
	}

	// The same pair of keys now passes `keys` (ensureKey refuses a public file that is not the key's).
	if c := r.run(false, "keys", "--out", r.out); c != 0 {
		t.Errorf("keys after the repaired cutover: exit %d, %q", c, r.stderr.String())
	}

	// A stop after the pending public half was removed and before the private one: the half-done mark is the private file, and the
	// run that finishes it leaves nothing behind, so the next rotation starts clean.
	if err := os.WriteFile(filepath.Join(r.secrets, "policy_key.next"), r.secret("policy_key"), 0o444); err != nil {
		t.Fatal(err)
	}
	r.recreated = nil
	if c := r.run(true, "rotate", "policy", "--cutover"); c != 0 {
		t.Fatalf("finishing from a lone pending private key: exit %d, %q", c, r.stderr.String())
	}
	for _, n := range []string{"policy_key.next", "policy_key.next_pub"} {
		if exists(filepath.Join(r.secrets, n)) {
			t.Errorf("%s is left behind", n)
		}
	}
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Errorf("the next rotation after the finished one: exit %d, %q", c, r.stderr.String())
	}
}

func TestRotatePolicyCutoverWithoutTheComposeSeamSaysItIsNotDone(t *testing.T) {
	r := newRotBox(t)
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	if c := r.install(r.pubOf("policy_key"), r.pubOf("policy_key.next")); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.rows = []trust.NodeRoot{node("n1", "active", 2)}
	if c := r.run(false, "rotate", "policy", "--cutover", "--yes"); c != ExitPartial || !strings.Contains(r.stdout.String(), "NOT DONE") {
		t.Errorf("exit %d, %q", c, r.stdout.String())
	}
}

// A node's name is text an admin typed: it reaches the terminal quoted.
func TestRotatePolicyPrintsANodeNameQuoted(t *testing.T) {
	r := newRotBox(t)
	if c := r.run(false, "rotate", "policy"); c != 0 {
		t.Fatal(r.stderr.String())
	}
	if c := r.install(r.pubOf("policy_key"), r.pubOf("policy_key.next")); c != 0 {
		t.Fatal(r.stderr.String())
	}
	r.rows = []trust.NodeRoot{{NodeID: "x", Name: "n1\x1b[31m\nfake: ready", Status: "active"}}
	if c := r.run(true, "rotate", "policy", "--status"); c != ExitNotReady {
		t.Fatalf("exit %d", c)
	}
	if strings.ContainsRune(r.stdout.String(), 0x1b) || strings.Contains(r.stdout.String(), "\nfake: ready") {
		t.Errorf("a control character of a node's name reached the terminal: %q", r.stdout.String())
	}
}

// The default reader of the nodes: what `ctrlz-admin trust --json` prints is parsed, and anything else is no answer.
func TestNodeRootsDefaultReaderRefusesWhatIsNotAList(t *testing.T) {
	for _, c := range []struct {
		out string
		ok  bool
	}{
		{`[{"node_id":"1","name":"a","status":"active","root_version":3},{"node_id":"2","name":"b","status":"pending","root_version":null}]`, true},
		{`[]`, true},
		{`null`, false},
		{``, false},
		{`{"nodes":[]}`, false},
		{`not json`, false},
	} {
		rows, err := parseNodeRoots([]byte(c.out))
		if (err == nil) != c.ok {
			t.Errorf("%q: %v", c.out, err)
		}
		if c.ok && c.out != `[]` && (len(rows) != 2 || rows[0].RootVersion == nil || *rows[0].RootVersion != 3 || rows[1].RootVersion != nil) {
			t.Errorf("%q: parsed %+v", c.out, rows)
		}
	}
}

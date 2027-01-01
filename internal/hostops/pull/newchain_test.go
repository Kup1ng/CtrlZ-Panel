package pull

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// What the off-site machine does after the server ran `backup init --new` (9.4): its pulls stop and delete nothing, since a new chain under a new key
// looks the same as a rewritten one, and the owner's --accept chain with the new key alone keeps the old copy whole beside a new one.
func TestPullAfterTheServerStartedANewChain(t *testing.T) {
	s := newServer(t)
	old := s.addBase(s.now)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	// The new repository of `init --new`: another directory and key, the restore value and the gap line first, then a base.
	key, err := catalog.GenerateKey(rngReader{})
	if err != nil {
		t.Fatal(err)
	}
	s.dir, s.signer = t.TempDir(), key
	s.now = s.now.Add(time.Hour)
	s.w = &catalog.Writer{Dir: s.dir, Signer: key, Lock: &mutexLock{}, Now: func() time.Time { return s.now }}
	for _, l := range []catalog.Line{
		{Kind: catalog.KindRestore, Restore: &catalog.RestoreInfo{Timeline: 2, Parent: 1, StoppedAt: "2026-12-01T08:00:00Z", PromotedAt: "2026-12-01T08:30:00Z", HeadID: 7}},
		{Kind: catalog.KindGap, Reason: "new_chain"},
	} {
		l.SysID, l.Rcpt = sysID, s.rc.Hash
		if _, err := s.w.Append(context.Background(), l); err != nil {
			t.Fatal(err)
		}
	}
	fresh := s.addBase(s.now.Add(time.Minute))
	p.now = s.now
	// Mutation: a chain under another key is taken because its files are new; the copy would then follow whoever rewrote the server.
	if _, err := p.run(); !errors.Is(err, ErrNotPrefix) && !errors.Is(err, catalog.ErrSignature) {
		t.Fatalf("a pull after the new chain: %v", err)
	}
	if !has(t, p.cfg.Dir, "base/"+old.Name) || has(t, p.cfg.Dir, "base/"+fresh.Name) {
		t.Fatal("the refused pull changed the copy")
	}
	// The new key alone: the old one is the thief's, and the new chain never needed it.
	p.cfg.VerifyKeys = []ed25519.PublicKey{key.Public()}
	to, err := AcceptChain(context.Background(), p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if rep, err := p.run(); err != nil || rep.Fetched != 1 {
		t.Fatalf("the first pull of the new chain: %+v %v", rep, err)
	}
	if !has(t, to, "base/"+old.Name) || !has(t, p.cfg.Dir, "base/"+fresh.Name) {
		t.Fatal("the old copy and the new one are not both there")
	}
}

// pulledAndRenewed is a copy that was pulled once and a server that then started a new chain under a new key, with its recipients changed when
// otherKeys is set, as a thief with root would before `init --new`.
func pulledAndRenewed(t *testing.T, otherKeys bool) (*server, *puller) {
	t.Helper()
	s := newServer(t)
	s.addBase(s.now)
	p := newPuller(t, s)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	key, err := catalog.GenerateKey(rngReader{})
	if err != nil {
		t.Fatal(err)
	}
	s.dir, s.signer = t.TempDir(), key
	s.now = s.now.Add(time.Hour)
	s.w = &catalog.Writer{Dir: s.dir, Signer: key, Lock: &mutexLock{}, Now: func() time.Time { return s.now }}
	if otherKeys {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		if s.rc, err = seal.ParseRecipients([]byte(id.Recipient().String() + "\n")); err != nil {
			t.Fatal(err)
		}
	}
	s.addBase(s.now.Add(time.Minute))
	p.now = s.now.Add(time.Minute)
	p.cfg.VerifyKeys = []ed25519.PublicKey{key.Public()}
	return s, p
}

// The recipients the old copy pinned stay pinned after --accept chain: it is the one check of recipients.txt that the server cannot write.
// Mutation: the new copy starts with no state, pins whatever the server now has and fetches it all without a word.
func TestAcceptChainKeepsThePinnedRecipients(t *testing.T) {
	_, p := pulledAndRenewed(t, true)
	if _, err := AcceptChain(context.Background(), p.cfg); err != nil {
		t.Fatal(err)
	}
	if _, err := p.run(); !errors.Is(err, ErrRecipients) {
		t.Fatalf("a new chain to other recipients: %v", err)
	}
	// The owner who did change them says so, and the pull goes on.
	if err := AcceptRecipients(context.Background(), p.cfg); err != nil {
		t.Fatal(err)
	}
	if rep, err := p.run(); err != nil || rep.Fetched != 1 {
		t.Fatalf("after --accept recipients: %+v %v", rep, err)
	}
}

// A copy that cannot be renamed is refused before anything is fetched or moved. Mutations: the check of the mount table is removed; a link is
// renamed, which leaves the old objects where nothing ages them.
func TestAcceptChainRefusesWhatItCannotMove(t *testing.T) {
	_, p := pulledAndRenewed(t, false)
	ctx := context.Background()
	fetched := p.rem.catalogs
	real := p.cfg.Dir
	if r, err := filepath.EvalSymlinks(filepath.Dir(real)); err == nil {
		real = filepath.Join(r, filepath.Base(real))
	}
	escaped := strings.NewReplacer(`\`, `\134`, " ", `\040`).Replace(real)
	mounted := p.cfg
	mounted.Mounts = func() ([]byte, error) { return []byte("41 22 8:17 / " + escaped + " rw - ext4 /dev/sdb1 rw\n"), nil }
	if _, err := AcceptChain(ctx, mounted); err == nil || !strings.Contains(err.Error(), "mount point") {
		t.Fatalf("a mount point: %v", err)
	}
	link := filepath.Join(t.TempDir(), "copy")
	if err := os.Symlink(p.cfg.Dir, link); err == nil {
		linked := p.cfg
		linked.Dir = link
		if _, err := AcceptChain(ctx, linked); err == nil || !strings.Contains(err.Error(), "not a directory") {
			t.Fatalf("a link: %v", err)
		}
	}
	if p.rem.catalogs != fetched || has(t, p.cfg.Dir+".1", "") {
		t.Fatal("a refused run fetched or moved")
	}
	// A trailing slash still names the sibling, not a directory inside the copy.
	slashed := p.cfg
	slashed.Dir += string(filepath.Separator)
	to, err := AcceptChain(ctx, slashed)
	if err != nil || to != p.cfg.Dir+".1" {
		t.Fatalf("%q %v", to, err)
	}
}

// A thief who holds the old key can date a line years ahead. The copy is still named 35 days after this machine set it aside, and a copy that has
// no record of that moment is named at once. Mutations: the newest line alone decides, and the copy is never named; the record is not written.
func TestACopyWithALineFromTheFutureIsStillNamed(t *testing.T) {
	s := newServer(t)
	start := s.now
	s.addBase(start)
	s.addBase(start.AddDate(70, 0, 0))
	p := newPuller(t, s)
	p.now = start.Add(time.Hour)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	to, err := AcceptChain(context.Background(), p.cfg)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Overdue(p.cfg.Dir, p.now.Add(keepOther-time.Hour)); err != nil || len(got) != 0 {
		t.Fatalf("before the time: %q %v", got, err)
	}
	if got, err := Overdue(p.cfg.Dir, p.now.Add(keepOther+time.Hour)); err != nil || !slices.Equal(got, []string{to}) {
		t.Fatalf("after the time: %q %v", got, err)
	}
	if err := os.Remove(filepath.Join(to, ".set-aside")); err != nil {
		t.Fatal(err)
	}
	if got, err := Overdue(p.cfg.Dir, p.now); err != nil || !slices.Equal(got, []string{to}) {
		t.Fatalf("with no record: %q %v", got, err)
	}
}

// The off-site disk is likely full when the new copy is started, since the old one stays. A write of its state that fails moves nothing, and a
// stop between the two renames is finished by the next run, so the pinned recipients are never lost. Mutations: the old copy moves before the new
// one holds its state; a run that finds no Dir makes an empty one, which pins whatever the server names.
func TestAcceptChainNeverLosesThePinnedRecipients(t *testing.T) {
	_, p := pulledAndRenewed(t, true)
	full := p.cfg
	full.save = func(string, state) error { return errors.New("no space left on device") }
	if to, err := AcceptChain(context.Background(), full); err == nil || to != "" || has(t, p.cfg.Dir+".1", "") {
		t.Fatalf("%q %v", to, err)
	}
	if st, err := loadState(p.cfg.Dir); err != nil || st.Rcpt == "" {
		t.Fatalf("the pin of the copy that stayed: %+v %v", st, err)
	}
	if _, err := AcceptChain(context.Background(), p.cfg); err != nil {
		t.Fatal(err)
	}
	// As a stop after the first rename leaves it.
	if err := os.Rename(p.cfg.Dir, nextCopy(p.cfg.Dir)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.run(); !errors.Is(err, ErrRecipients) {
		t.Fatalf("a pull after a stop between the renames: %v", err)
	}
}

// One earlier copy that does not read does not stop the others from ageing, and the old ones are named for the person who has to delete them.
// Mutations: ageing returns at the first error; a copy older than 35 days is not listed, or a young one is.
func TestEarlierCopiesAgeOnAndAreNamed(t *testing.T) {
	s := newServer(t)
	start := s.now
	first := s.addBase(start)
	s.addBase(start.Add(24 * time.Hour))
	s.addBase(start.Add(48 * time.Hour))
	p := newPuller(t, s)
	p.now = start.Add(49 * time.Hour)
	if _, err := p.run(); err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptChain(context.Background(), p.cfg); err != nil {
		t.Fatal(err)
	}
	// .1 sorts before .2: the good copy is moved there, behind one whose state file is torn.
	bad, good := p.cfg.Dir+".1", p.cfg.Dir+".2"
	if err := os.Rename(bad, good); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(bad, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(bad, stateFile), []byte("{"), 0o640); err != nil {
		t.Fatal(err)
	}
	if n, err := ageRetired(p.cfg.Dir, start.Add(400*24*time.Hour)); err == nil || n != 1 || has(t, good, "base/"+first.Name) {
		t.Fatalf("%d %v", n, err)
	}
	// A copy that does not read is named whatever its age; the good one only 35 days after it was set aside.
	young, err := Overdue(p.cfg.Dir, start.Add(49*time.Hour+keepOther-time.Hour))
	if err != nil || !slices.Equal(young, []string{bad}) {
		t.Fatalf("%q %v", young, err)
	}
	old, err := Overdue(p.cfg.Dir, start.Add(49*time.Hour+keepOther+time.Hour))
	if err != nil || !slices.Equal(old, []string{bad, good}) {
		t.Fatalf("%q %v", old, err)
	}
	if none, err := Overdue(filepath.Join(t.TempDir(), "no", "repo"), start); err != nil || len(none) != 0 {
		t.Fatalf("%q %v", none, err)
	}
}

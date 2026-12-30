package restore

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// Tests of the fourth review round of package C1R (R3-2, R3-7, C1R-SEC-r3-1, C1R-SEC-r3-2).

// TestFinishWritesOnlyFlagNamesToTheSignedLine (R3-2, C1R-SEC-r3-1): the flags of restore.json carry reasons (`stale-facts:mistake`,
// `skip-clickhouse:user_request`), and the signed line accepts names only. The run goes through a real catalog.Writer to the end, so the validator of the line
// is the one that decides. Mutation: copying s.Flags unchanged fails step 10 with "a restore flag is not a flag name" and leaves the services stopped.
func TestFinishWritesOnlyFlagNamesToTheSignedLine(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	flags := []string{"stale-facts:mistake", "closing-only:user_request", "undelete:mistake", "skip-clickhouse:user_request", "clickhouse", "secrets", "stale-facts:other"}
	p, err := r.cfg.Start(ctx, r.in, flags)
	if err != nil {
		t.Fatal(err)
	}
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatalf("step 10 with reason flags: %v", err)
	}
	last := lastLine(t, r.repo)
	want := "stale-facts,closing-only,undelete,skip-clickhouse,clickhouse,secrets"
	if got := strings.Join(last.Restore.Flags, ","); last.Kind != catalog.KindRestore || got != want {
		t.Fatalf("flags of the signed line: %q, want %q", got, want)
	}
	// the reasons stay in restore.json, where the next reader and the audit row take them from
	st, _ := Load(Path(r.cfg.Ops))
	if !strings.Contains(strings.Join(st.Flags, " "), "stale-facts:mistake") {
		t.Fatalf("restore.json lost the reasons: %v", st.Flags)
	}
}

// TestSwapMarkIsWrittenBeforeRestoreOthersTruncates (R3-7): the context of step 9 carries the mark, and calling it saves CHSwapBegun to restore.json.
// Mutation: a step 9 without WithSwapMark leaves the mark unsaved and the skip below cannot tell the swap began.
func TestSwapMarkIsWrittenBeforeRestoreOthersTruncates(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"clickhouse"})
	if err != nil {
		t.Fatal(err)
	}
	h := &swapHost{fakeHost: r.host, ops: r.cfg.Ops}
	r.cfg.Host = h
	if err := r.cfg.Run(ctx, p, r.lines); err == nil {
		t.Fatal("the swap that failed in the middle was reported as done")
	}
	st, _ := Load(Path(r.cfg.Ops))
	if !st.CHSwapBegun || st.Step != 8 {
		t.Fatalf("restore.json after a swap that began and failed: step %d, swap begun %v", st.Step, st.CHSwapBegun)
	}
	// the skip now keeps the set chosen, and says the tables are part restored
	partial, err := SkipClickHouse(Path(r.cfg.Ops), "mistake")
	if err != nil || !partial {
		t.Fatalf("skip after the swap began: partial %v, %v", partial, err)
	}
	st, _ = Load(Path(r.cfg.Ops))
	if st.CHLine != 77 || !hasFlag(st.Flags, "skip-clickhouse") || hasFlag(st.Flags, "clickhouse") {
		t.Fatalf("state after the skip: %+v", st)
	}
}

type swapHost struct {
	*fakeHost
	ops string
}

func (h *swapHost) ChooseCH(State) (int64, error) { return 77, nil }
func (h *swapHost) RestoreOthers(ctx context.Context, _ State) error {
	if err := MarkSwapBegun(ctx); err != nil {
		return err
	}
	return errors.New("ClickHouse went away after the first TRUNCATE")
}

// TestSkipBeforeTheSwapDropsTheSet: a skip of a step 9 that never reached its first TRUNCATE (a refused definition) keeps no set: the server holds what it
// held, the cutoff is the base's.
func TestSkipBeforeTheSwapDropsTheSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "restore.json")
	if err := Save(p, State{Step: 8, Flags: []string{"clickhouse"}, CHLine: 5}); err != nil {
		t.Fatal(err)
	}
	partial, err := SkipClickHouse(p, "mistake")
	if err != nil || partial {
		t.Fatalf("partial %v, %v", partial, err)
	}
	if st, _ := Load(p); st.CHLine != 0 {
		t.Fatalf("the set stayed chosen: %d", st.CHLine)
	}
}

// TestSkippedAfterASwapStillReopensPurgesSinceTheSet (C1R-SEC-r3-2): the set is from day D-3, the base from D-1, and the swap began. After the skip,
// RestoreOthers takes the earlier time, so an erasure masked between them is reopened. Mutation: judging a skipped step 9 by the base alone gives the base's
// cutoff and the first check fails.
func TestSkippedAfterASwapStillReopensPurgesSinceTheSet(t *testing.T) {
	h, r := newHost(t)
	h.Lines = []catalog.Line{
		{N: 1, Kind: catalog.KindBase, StartTime: "2026-12-01T10:00:00Z"},
		{N: 2, Kind: catalog.KindClickHouse, Time: "2026-11-28T03:00:00Z"},
	}
	h.ClickHouse = func(context.Context, catalog.Line) error { t.Error("a skipped step restored a set"); return nil }
	var script string
	r.psql = func(s string) (string, error) { script = s; return "", nil }
	st := State{BaseLine: 1, CHLine: 2, CHSwapBegun: true, StoppedAt: "2026-12-01T12:00:00Z", Flags: []string{"skip-clickhouse:mistake"}}
	if err := h.RestoreOthers(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "2026-11-28 02:00:00+00") {
		t.Fatalf("the cutoff does not reach back to the set: %s", script)
	}
	// Tables that attached hold the set and no later hour, so the hours after it are marked here too. Mutation: marking only when --clickhouse ran to
	// its end leaves them unmarked.
	if !strings.Contains(script, "ctrlz.analytics_gaps") {
		t.Fatalf("a part restored set marks no gap: %s", script)
	}
	// a skip before the swap began is judged by the base alone
	script = ""
	st = State{BaseLine: 1, Flags: []string{"skip-clickhouse:mistake"}}
	if err := h.RestoreOthers(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(script, "2026-12-01 09:00:00+00") {
		t.Fatalf("the cutoff of a skip before the swap: %s", script)
	}
	// No set came back: the live analytics are as they were. Mutation: marking the hours since the base all the same calls present figures lost.
	if strings.Contains(script, "analytics_gaps") {
		t.Fatalf("a gap is marked with no set restored: %s", script)
	}
	// a line that restore.json names and the catalog lacks refuses, never guesses
	st = State{BaseLine: 1, CHLine: 99, CHSwapBegun: true, Flags: []string{"skip-clickhouse:mistake"}}
	if err := h.RestoreOthers(context.Background(), st); err == nil {
		t.Fatal("a missing set line was passed over")
	}
}

// TestCatalogFlags: names only, once each, in order.
func TestCatalogFlags(t *testing.T) {
	got := strings.Join(catalogFlags([]string{"a:x", "b", "a:y", "c:z"}), ",")
	if got != "a,b,c" {
		t.Fatal(got)
	}
	if catalogFlags(nil) != nil {
		t.Fatal("nil in, something out")
	}
}

// signingKey makes a fresh key and its private PEM, for the tests of the replace-mode placing of policy_key and catalog_key.
func signingKey(t *testing.T) (ed25519.PublicKey, []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	b, err := trust.MarshalPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pub, b
}

func grantRoot(t *testing.T, dir string, role signv1.Role, pubs ...ed25519.PublicKey) {
	t.Helper()
	var ids [][]byte
	for _, p := range pubs {
		id, err := hex.DecodeString(trust.KeyIDHex(p))
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, id)
	}
	b, err := trust.EncodeRoot(&signv1.Root{Version: 1, Roles: []*signv1.RoleGrant{{Role: role, KeyIds: ids}}})
	if err != nil {
		t.Fatal(err)
	}
	wf(t, filepath.Join(dir, trust.RootFile), string(b), 0o644)
}

// TestReplaceKeepsALiveSigningKeyThatTheRootGrants (C1R-SEC-r3-4): the object holds a policy key from before a rotation, the installed root grants the live
// key only. Mutation: writing the object's file over it changes the bytes of the live key and the hub signs with a key the nodes refuse.
func TestReplaceKeepsALiveSigningKeyThatTheRootGrants(t *testing.T) {
	r := newSecretsRig(t)
	livePub, liveKey := signingKey(t)
	_, oldKey := signingKey(t)
	wf(t, filepath.Join(r.cfg.Dir, "policy_key"), string(liveKey), 0o644)
	wf(t, filepath.Join(r.cfg.Dir, "pg_super"), "live", 0o644)
	grantRoot(t, r.cfg.Trust, signv1.Role_ROLE_POLICY, livePub)
	set := &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/policy_key": bytes.Clone(oldKey), "secrets/pg_super": []byte("from-object")})}
	r.setOpen(set, 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{Flags: []string{"secrets"}}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "policy_key"))
	if !bytes.Equal(got, liveKey) {
		t.Fatal("the live policy key was replaced by an older one that the root does not grant")
	}
	if b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "pg_super")); string(b) != "from-object" {
		t.Fatalf("an ordinary secret was not replaced: %q", b)
	}
	if !strings.Contains(r.out.String(), "policy_key: kept") || strings.Contains(r.out.String(), "PRIVATE KEY") {
		t.Fatalf("the output: %q", r.out.String())
	}

}

// TestReplacePlacesTheObjectsSigningKeyWhenTheRootGrantsIt: the root grants the object's key (a restore of a server whose key the root names), so the file
// is placed as before.
func TestReplacePlacesTheObjectsSigningKeyWhenTheRootGrantsIt(t *testing.T) {
	r := newSecretsRig(t)
	_, liveKey := signingKey(t)
	objPub, objKey := signingKey(t)
	wf(t, filepath.Join(r.cfg.Dir, "policy_key"), string(liveKey), 0o644)
	grantRoot(t, r.cfg.Trust, signv1.Role_ROLE_POLICY, objPub)
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/policy_key": bytes.Clone(objKey)})}, 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{Flags: []string{"secrets"}}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "policy_key"))
	if !bytes.Equal(got, objKey) {
		t.Fatal("the object's key was not placed although the root grants it")
	}
}

// TestSecretsDryRunFindsTheRefusalsOfStep4InStep1 (R3-6): a kek line with other bytes than the object's, a Compose file that does not read and a directory that
// cannot be written are all reported before anything is written, together. Mutation: a dry run that skips the merge reports nothing for the first case.
func TestSecretsDryRunFindsTheRefusalsOfStep4InStep1(t *testing.T) {
	r := newSecretsRig(t)
	// the server's kek file holds line 1 with other bytes than the object's
	other := strings.Replace(keyText("sms_cred", 1), keyLineText(1), "1 "+strings.Repeat("A", 43), 1)
	wf(t, filepath.Join(r.cfg.Dir, "kek_sms_cred"), other, 0o644)
	r.cfg.Open = func(context.Context) (*SecretsSet, catalog.Line, error) {
		return &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/kek_sms_cred": []byte(keyText("sms_cred", 1, 2)), "compose.env": []byte("CTRLZ_FOO=1\n")})}, catalog.Line{N: 9, Kind: catalog.KindSecrets}, nil
	}
	r.h.Secrets = r.cfg
	problems, err := r.h.SecretsDryRun(context.Background(), SecretsReplace)
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 1 || !strings.Contains(problems[0], "sms_cred") || !strings.Contains(problems[0], "nothing was replaced") {
		t.Fatalf("problems: %v", problems)
	}
	if b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "kek_sms_cred")); string(b) != other {
		t.Fatal("the dry run changed the live key file")
	}
	// a release without .env.example and Compose file
	r.rel = t.TempDir()
	problems, _ = r.h.SecretsDryRun(context.Background(), SecretsReplace)
	if len(problems) != 3 {
		t.Fatalf("a release tree with no Compose file and no .env.example gave %v", problems)
	}
	// a live server places nothing, so there is nothing to refuse
	if p, err := r.h.SecretsDryRun(context.Background(), SecretsLive); err != nil || p != nil {
		t.Fatalf("live: %v %v", p, err)
	}
	// nothing was left behind by the probes
	for _, d := range []string{r.cfg.Dir, filepath.Dir(r.cfg.ComposeEnv), r.cfg.Trust} {
		ents, _ := os.ReadDir(d)
		for _, e := range ents {
			if strings.HasPrefix(e.Name(), ".probe-") {
				t.Errorf("a probe file stayed in %s", d)
			}
		}
	}
}

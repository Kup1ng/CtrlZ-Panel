package rehearse

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/totp"
	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/tenant"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// fnRunner answers every verb by a function of the verb and its standard input, and records the verbs.
type fnRunner struct {
	verbs []string
	fn    func(verb, stdin string) (string, error)
}

func (r *fnRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	return r.RunStdin(ctx, nil, name, args...)
}

func (r *fnRunner) RunStdin(_ context.Context, in io.Reader, _ string, args ...string) ([]byte, error) {
	var stdin string
	if in != nil {
		b, _ := io.ReadAll(in)
		stdin = string(b)
	}
	verb := args[1]
	r.verbs = append(r.verbs, verb)
	switch verb {
	case "pg-image":
		return []byte("pg:stub\n"), nil
	case "image":
		return []byte("ctrlz:stub\n"), nil
	}
	out, err := r.fn(verb, stdin)
	return []byte(out), err
}

func fnRig(t *testing.T, fn func(verb, stdin string) (string, error)) (*RealRig, *fnRunner) {
	t.Helper()
	r := &fnRunner{fn: fn}
	live := &restore.RealHost{Run: r, Script: "/x/host-backup.sh", PGData: filepath.Join(t.TempDir(), "data"), PGUID: -1, RehearsalScript: "/x/host-rehearsal.sh", RehearsalDir: t.TempDir(), Ops: t.TempDir()}
	for _, d := range []string{"pw", "secrets"} {
		if err := os.MkdirAll(filepath.Join(live.RehearsalDir, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	h := live.ForRehearsal()
	return &RealRig{Cfg: restore.Config{Host: h, Ops: live.Ops}, Host: h, ArtifactsDir: t.TempDir()}, r
}

// Check 3 starts the database, runs the release's migrate and reads the migration it reached; an empty answer or a failing one-off fails it.
func TestCheck3RunsTheReleaseMigrateAgainstTheRehearsal(t *testing.T) {
	migrate := "182"
	rig, r := fnRig(t, func(verb, stdin string) (string, error) {
		switch {
		case verb == "run":
			return "", nil
		case verb == "scratch-psql":
			return "mig|" + migrate + "\n", nil
		}
		return "", nil
	})
	facts, err := rig.Check(context.Background(), 3)
	if err != nil || facts["migration"] != 182 {
		t.Fatalf("%v %v", facts, err)
	}
	if strings.Join(r.verbs, " ") != "prepare pg-image start setpw repair image run scratch-psql" {
		t.Fatalf("verbs %v", r.verbs)
	}
	migrate = "0"
	if _, err := rig.Check(context.Background(), 3); err == nil {
		t.Fatal("a database with no migration passed")
	}
	rig2, _ := fnRig(t, func(verb, _ string) (string, error) {
		if verb == "run" {
			return "", errors.New("exit 1")
		}
		return "", nil
	})
	if _, err := rig2.Check(context.Background(), 3); err == nil {
		t.Fatal("a failing migrate passed")
	}
}

func keyFile(domain string, n int) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(n*13 + i + len(domain))
	}
	return "# ctrlz keyring domain=" + domain + "\n" + strconv.Itoa(n) + " " + base64.RawURLEncoding.EncodeToString(raw) + "\n"
}

// Check 6 opens the newest sealed value of each domain with the kek_ files of the newest secrets object, with the context of the writing package, and says
// which domain failed and never what the value was. The values are sealed here by the exported functions of the packages that write them where they have one.
func TestCheck6OpensEachDomainsNewestValue(t *testing.T) {
	domains := []string{keyring.DomainDOHToken, keyring.DomainUserTOTP, keyring.DomainAdminTOTP, keyring.DomainOTPDelivery, keyring.DomainSMSCred, keyring.DomainAuthMAC, keyring.DomainAdminMAC, keyring.DomainInviteSign}
	files := map[string][]byte{}
	entries := map[string][]byte{}
	for _, d := range domains {
		files[d] = []byte(keyFile(d, 1))
		entries["secrets/kek_"+d] = files[d]
	}
	ring, err := keyring.LoadTexts(files)
	if err != nil {
		t.Fatal(err)
	}
	ep, tenant, user, admin, gw, ob := uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New(), uuid.New()
	seal := func(d string, c keyring.Context) string {
		ct, err := ring.Seal(d, c, []byte("a value that is never printed"))
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(ct)
	}
	hash := sha256.Sum256([]byte("code"))
	rows := map[string]string{
		"endpoints.doh_token_ct":      seal(keyring.DomainDOHToken, endpoints.TokenAAD(ep)) + "|" + ep.String(),
		"endpoints.claim_link_ct":     seal(keyring.DomainDOHToken, keyring.RowContext([]uuid.UUID{ep}, "claim_link")) + "|" + ep.String(),
		"users.totp_secret_ct":        seal(keyring.DomainUserTOTP, totp.UserAAD(tenant, user)) + "|" + tenant.String() + "|" + user.String(),
		"admin_users.totp_secret_ct":  seal(keyring.DomainAdminTOTP, totp.AdminAAD(admin)) + "|" + admin.String(),
		"otp_challenges.delivery_ct":  seal(keyring.DomainOTPDelivery, keyring.DigestContext(hash[:], "+989120000000", "login")) + "|+989120000000|login|" + hex.EncodeToString(hash[:]),
		"sms_gateways.credentials_ct": seal(keyring.DomainSMSCred, keyring.RowContext([]uuid.UUID{gw}, "sms_ir")) + "|" + gw.String() + "|sms_ir",
		"sms_outbox.params_ct":        seal(keyring.DomainSMSCred, keyring.RowContext([]uuid.UUID{ob}, "+989120000001")) + "|" + ob.String() + "|+989120000001",
	}
	answer := func() string {
		var b strings.Builder
		for k, v := range rows {
			fmt.Fprintf(&b, "v|%s|%s\n", k, v)
		}
		return b.String()
	}
	rig, _ := fnRig(t, func(verb, stdin string) (string, error) {
		if verb == "scratch-psql" && strings.Contains(stdin, "'v|") {
			return answer(), nil
		}
		return "", nil
	})
	rig.Host.Secrets = restore.SecretsConfig{Open: func(context.Context) (*restore.SecretsSet, catalog.Line, error) {
		cp := map[string][]byte{}
		for k, v := range entries {
			cp[k] = append([]byte(nil), v...)
		}
		return &restore.SecretsSet{Entries: cp}, catalog.Line{N: 1, Kind: catalog.KindSecrets}, nil
	}}
	facts, err := rig.Check(context.Background(), 6)
	if err != nil {
		t.Fatalf("%v %v", facts, err)
	}
	if facts["opened_"+keyring.DomainSMSCred] != 2 || facts["opened_"+keyring.DomainDOHToken] != 2 || facts["failed_"+keyring.DomainUserTOTP] != 0 {
		t.Errorf("facts %v", facts)
	}
	// A value of another tenant's row does not open: the context is the row's.
	rows["users.totp_secret_ct"] = strings.Replace(rows["users.totp_secret_ct"], tenant.String(), uuid.NewString(), 1)
	facts, err = rig.Check(context.Background(), 6)
	if err == nil || facts["failed_"+keyring.DomainUserTOTP] != 1 || strings.Contains(err.Error(), "never printed") {
		t.Fatalf("a value under another row's context opened: %v %v", facts, err)
	}
	// A key file that lacks the number the value names fails the domain too.
	entries["secrets/kek_"+keyring.DomainSMSCred] = []byte(keyFile(keyring.DomainSMSCred, 2))
	if _, err = rig.Check(context.Background(), 6); err == nil || !strings.Contains(err.Error(), "sms_gateways.credentials_ct") {
		t.Fatalf("a key file without the key number passed: %v", err)
	}
}

func entryRow(t *testing.T, seq uint64, prev [32]byte, tamper bool) (row string, hash [32]byte) {
	t.Helper()
	e := &policyv1.ConfigEntry{Seq: seq, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, PrevHash: prev[:], CreatedAt: 1}
	payload, err := proto.Marshal(e)
	if err != nil {
		t.Fatal(err)
	}
	if err := wire.ValidateEntry(e); err != nil {
		t.Fatalf("the test's entry is not valid: %v", err)
	}
	hash = wire.EntryHash(prev, payload)
	shown := hash
	if tamper {
		shown[0] ^= 1
	}
	return fmt.Sprintf("e|%d|%s|%s|%s\n", seq, hex.EncodeToString(prev[:]), hex.EncodeToString(shown[:]), hex.EncodeToString(payload)), hash
}

// snapshotRow stores a snapshot of the entry at seq in the rig's store and returns the `s|` row that the restart's snapshot has in config_snapshot.
func snapshotRow(t *testing.T, dir string, seq uint64, h [32]byte) string {
	t.Helper()
	b, err := proto.Marshal(&signv1.Snapshot{Seq: seq, EntryHash: h[:]})
	if err != nil {
		t.Fatal(err)
	}
	ref := storeArtifact(t, dir, b)
	return fmt.Sprintf("s|%d|%s|%s\n", seq, hex.EncodeToString(h[:]), hex.EncodeToString(ref))
}

// Check 9 reads the log that the one-off wrote and decodes it with the shared module: the chain must hold, the hash of an entry must be the one wire.EntryHash
// gives, the flag must be clear, the first entry has 32 zero bytes before it and a sequence above the head floor, and the log has its snapshot (9.8).
func TestCheck9ReadsTheLogTheCompilerWrote(t *testing.T) {
	var zero [32]byte
	r1, h1 := entryRow(t, 11, zero, false)
	r2, h2 := entryRow(t, 12, h1, false)
	flag := "r|false\n"
	body := r1 + r2
	var rig *RealRig
	snap := func() string { return snapshotRow(t, rig.ArtifactsDir, 12, h2) }
	noSnap := false
	rig, _ = fnRig(t, func(verb, stdin string) (string, error) {
		if verb == "scratch-psql" && strings.Contains(stdin, "FROM ctrlz.config_log") {
			if noSnap {
				return body + flag, nil
			}
			return body + snap() + flag, nil
		}
		return "", nil
	})
	facts, err := rig.readLog(context.Background(), 10)
	if err != nil || facts["entries"] != 2 {
		t.Fatalf("%v %v", facts, err)
	}
	bad, _ := entryRow(t, 11, zero, true)
	body = bad + r2
	if _, err := rig.readLog(context.Background(), 10); err == nil || !strings.Contains(err.Error(), "hash") {
		t.Fatalf("a wrong hash passed: %v", err)
	}
	body, flag = r1+r2, "r|true\n"
	if _, err := rig.readLog(context.Background(), 10); err == nil {
		t.Fatal("a flag that is still set passed")
	}
	body, flag = "", "r|false\n"
	if _, err := rig.readLog(context.Background(), 10); err == nil {
		t.Fatal("an empty log passed")
	}
}

// 9.8 and 9.10 check 9: entries with no snapshot row, a first entry that has a previous hash, and a first entry at or below the floor each fail. Mutation:
// restoring the early `return facts, nil` for a short log, dropping the zero-hash rule or the floor rule makes the matching case pass.
func TestCheck9HoldsTheRestartToItsThreeGuarantees(t *testing.T) {
	var zero, other [32]byte
	other[0] = 7
	r1, h1 := entryRow(t, 11, zero, false)
	run := func(body string, withSnap bool, seq uint64, h [32]byte, floor uint64) error {
		var rig *RealRig
		rig, _ = fnRig(t, func(verb, stdin string) (string, error) {
			if verb == "scratch-psql" && strings.Contains(stdin, "FROM ctrlz.config_log") {
				if withSnap {
					return body + snapshotRow(t, rig.ArtifactsDir, seq, h) + "r|false\n", nil
				}
				return body + "r|false\n", nil
			}
			return "", nil
		})
		_, err := rig.readLog(context.Background(), floor)
		return err
	}
	if err := run(r1, true, 11, h1, 10); err != nil {
		t.Fatalf("the good log: %v", err)
	}
	if err := run(r1, false, 11, h1, 10); err == nil || !strings.Contains(err.Error(), "no snapshot") {
		t.Errorf("entries with no snapshot row passed: %v", err)
	}
	if err := run(r1, true, 11, h1, 11); err == nil || !strings.Contains(err.Error(), "floor") {
		t.Errorf("a first entry at the floor passed: %v", err)
	}
	if err := run(r1, true, 11, h1, 500); err == nil {
		t.Error("a first entry below the floor passed")
	}
	// A first entry that has a previous hash is a log that continues an older one, not a restart.
	rp, hp := entryRow(t, 11, other, false)
	if err := run(rp, true, 11, hp, 10); err == nil || !strings.Contains(err.Error(), "zero") {
		t.Errorf("a first entry with a previous hash passed: %v", err)
	}
}

// readArtifact refuses a hash that is not the file's content and never reads a path outside the directory.
func TestReadArtifactChecksTheNameAgainstTheBytes(t *testing.T) {
	dir := t.TempDir()
	data := []byte("blob")
	sum := sha256.Sum256(data)
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(sum[:])), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if b, err := readArtifact(dir, sum[:]); err != nil || string(b) != "blob" {
		t.Fatalf("%q %v", b, err)
	}
	other := sha256.Sum256([]byte("other"))
	if err := os.WriteFile(filepath.Join(dir, hex.EncodeToString(other[:])), data, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readArtifact(dir, other[:]); err == nil {
		t.Fatal("a file that is not its name was accepted")
	}
	if _, err := readArtifact(dir, []byte("../x")); err == nil {
		t.Fatal("a short hash named a path")
	}
}

// judgeTenant: another tenant's rows changed, more rows than were staged, and a count that is not the staged one less the refused all fail.
func TestJudgeTenant(t *testing.T) {
	mk := func(rows int, md5 string) sums {
		return sums{"profiles": {"A": {2, "x"}, "B": {rows, md5}}, "tenants": {"A": {1, "t"}, "B": {1, "tb"}}}
	}
	before := mk(3, "b")
	if err := judgeTenant(before, mk(3, "b"), "B", restoreCounts(0), map[string]int{}); err != nil {
		t.Fatalf("a whole restore failed: %v", err)
	}
	if err := judgeTenant(before, mk(2, "b2"), "B", restoreCounts(1), map[string]int{}); err != nil {
		t.Fatalf("one refused row failed: %v", err)
	}
	if judgeTenant(before, mk(2, "b2"), "B", restoreCounts(0), map[string]int{}) == nil {
		t.Error("a missing row passed")
	}
	if judgeTenant(before, mk(4, "b3"), "B", restoreCounts(0), map[string]int{}) == nil {
		t.Error("a row more than staged passed")
	}
	other := sums{"profiles": {"A": {2, "changed"}, "B": {3, "b"}}, "tenants": {"A": {1, "t"}, "B": {1, "tb"}}}
	if judgeTenant(before, other, "B", restoreCounts(0), map[string]int{}) == nil {
		t.Error("another tenant's changed rows passed")
	}
}

func restoreCounts(refused int) tenant.Counts { return tenant.Counts{Refused: refused} }

// The tenant host of check 8: the extract and the recovery do nothing (the dump was taken before the erasure), the dump is the one this check took, the load
// reads that file into the rehearsal and removes it, and the note and the rotation do nothing.
func TestCheck8HostLoadsTheDumpAndDoesNothingElse(t *testing.T) {
	var loaded []string
	rig, r := fnRig(t, func(verb, stdin string) (string, error) {
		if verb == "scratch-psql" {
			loaded = append(loaded, stdin)
		}
		return "", nil
	})
	dump := filepath.Join(t.TempDir(), "tenant-stage-x.sql")
	if err := os.WriteFile(dump, []byte("CREATE SCHEMA tenant_extract;\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &rehearsalTenantHost{r: rig, dump: dump}
	ctx := context.Background()
	if err := h.RecoverScratch(ctx); err != nil {
		t.Fatal(err)
	}
	if out, err := h.ScratchRun(ctx, "anything"); out != "" || err != nil || len(r.verbs) != 0 {
		t.Fatalf("the extract ran: %q %v %v", out, err, r.verbs)
	}
	if p, _ := h.ScratchDump(ctx); p != dump {
		t.Fatalf("dump %q", p)
	}
	if err := h.LoadStage(ctx, dump); err != nil || len(loaded) != 1 || !strings.Contains(loaded[0], "tenant_extract") {
		t.Fatalf("%v %v", loaded, err)
	}
	if _, err := os.Stat(dump); err == nil {
		t.Error("the dump outlived its load")
	}
	if left, err := h.Rotate(ctx, []string{"a b"}, nil); left != nil || err != nil {
		t.Error("the rotation did something")
	}
	if err := h.Note(ctx, map[string]string{"tenant": "x"}); err != nil {
		t.Error(err)
	}
}

type fakeLive struct{ read string }

func (f fakeLive) RunScript(_ context.Context, script string) (string, error) {
	if strings.Contains(script, "pg_attribute") {
		return "col|audit_log|id\ncol|audit_log|entry_hash\ncol|audit_log|at\n", nil
	}
	return f.read, nil
}

// Check 5's second half: the facts of the live database are replayed into the rehearsal, and every audit row above the restored head must be there with the
// facts' hash. A rig with no live reader stays partial.
func TestCheck5ReplaysTheLiveFactsIntoTheRehearsal(t *testing.T) {
	hash := strings.Repeat("ab", 32)
	have := "6|" + hash + "\n7|" + hash + "\n"
	rig, _ := fnRig(t, func(verb, stdin string) (string, error) {
		switch {
		case strings.Contains(stdin, "max(id), 0) FROM ctrlz.audit_log"):
			return "head|5\n", nil
		case strings.Contains(stdin, "WHERE id > 5"):
			return have, nil
		}
		return "", nil
	})
	rig.Live = fakeLive{read: "schema|182\n" +
		`audit_log|{"id":4,"entry_hash":"\\x` + hash + `"}` + "\n" +
		`audit_log|{"id":6,"entry_hash":"\\x` + hash + `"}` + "\n" +
		`audit_log|{"id":7,"entry_hash":"\\x` + hash + `"}` + "\n"}
	facts := map[string]int{}
	if err := rig.replayFacts(context.Background(), facts); err != nil || facts["replay_rows"] != 2 {
		t.Fatalf("%v %v", facts, err)
	}
	if rig.facts == nil {
		t.Error("check 9 would have no facts")
	}
	have = "6|" + hash + "\n" // the chain did not follow for row 7
	if err := rig.replayFacts(context.Background(), map[string]int{}); err == nil {
		t.Fatal("a missing audit row passed")
	}
	have = "6|" + hash + "\n7|" + strings.Repeat("cd", 32) + "\n"
	if err := rig.replayFacts(context.Background(), map[string]int{}); err == nil {
		t.Fatal("a different hash passed")
	}
	rig.Live = nil
	if err := rig.replayFacts(context.Background(), map[string]int{}); !errors.Is(err, ErrPartial) {
		t.Fatalf("no live reader: %v", err)
	}
}

// TestCheck9RestartsTheLogWithNoLiveFacts (JOIN-R2-1): a rig with no live reader (a bare machine) restarts the log from the catalog and the restored log alone;
// a rig that has a live reader but no facts (5 did not get there) still refuses. Mutation: the old refusal for nil facts fails the first half.
func TestCheck9RestartsTheLogWithNoLiveFacts(t *testing.T) {
	var scripts []string
	rig, _ := fnRig(t, func(verb, stdin string) (string, error) {
		if verb == "scratch-psql" {
			scripts = append(scripts, stdin)
		}
		return "", nil
	})
	rig.Live = nil
	out, err := rig.restartLog(context.Background())
	if err != nil || out == nil || len(scripts) != 1 || !strings.Contains(scripts[0], "log_restart_wanted = true") {
		t.Fatalf("%v %v scripts=%d", out, err, len(scripts))
	}
	rig.Live = fakeLive{}
	if _, err := rig.restartLog(context.Background()); err == nil {
		t.Fatal("a rig with a live reader and no facts restarted the log")
	}
}

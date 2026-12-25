package restore

import (
	"context"
	"encoding/base64"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
)

// Package C1R tests (p7-admin-ops 9.13 item 17). Every secret value below is made from a fixed pattern of bytes, and a test that prints must show
// none of it.

const markerValue = "MARKER-NOT-A-SECRET-0123456789"

func wf(t *testing.T, p, body string, mode os.FileMode) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
}

// keyText is a key file of the given domain with the numbers, each key a distinct 32-byte pattern.
func keyText(domain string, nums ...int) string {
	var b strings.Builder
	b.WriteString("# ctrlz keyring domain=" + domain + "\n")
	for _, n := range nums {
		b.WriteString(keyLineText(n) + "\n")
	}
	return b.String()
}

func keyLineText(n int) string {
	raw := make([]byte, 32)
	for i := range raw {
		raw[i] = byte(n*7 + i)
	}
	return strconv.Itoa(n) + " " + base64.RawURLEncoding.EncodeToString(raw)
}

type secretsRig struct {
	h   *RealHost
	rel string
	cfg SecretsConfig
	out *strings.Builder
}

func newSecretsRig(t *testing.T) *secretsRig {
	t.Helper()
	h, _ := newHost(t)
	root := t.TempDir()
	r := &secretsRig{h: h, rel: filepath.Join(root, "release"), out: &strings.Builder{}}
	wf(t, filepath.Join(r.rel, "deploy/compose/docker-compose.yml"), "secrets:\n  pg_super:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/pg_super\n  policy_key:\n    file: ${CTRLZ_SECRETS_DIR:-../../secrets}/policy_key\n", 0o644)
	wf(t, filepath.Join(r.rel, "deploy/compose/.env.example"), "CTRLZ_ENV_FILE=\nCTRLZ_FOO=\n# CTRLZ_BAR=\n", 0o644)
	r.cfg = SecretsConfig{
		Dir: filepath.Join(root, "secrets"), ComposeEnv: filepath.Join(root, "etc/compose.env"), Trust: filepath.Join(root, "etc/trust"),
		Conf: filepath.Join(root, "etc/backup"), ReleaseDir: func() string { return r.rel },
	}
	h.Secrets = r.cfg
	h.Out = r.out
	return r
}

func (r *secretsRig) setOpen(set *SecretsSet, ln int64) {
	r.cfg.Open = func(context.Context) (*SecretsSet, catalog.Line, error) {
		return set, catalog.Line{N: ln, Kind: catalog.KindSecrets}, nil
	}
	r.h.Secrets = r.cfg
}

func fullSet() *SecretsSet {
	return &SecretsSet{Release: "1.2.0", Entries: entriesOf(map[string][]byte{
		"secrets/pg_super":     []byte(markerValue + "-pg"),
		"secrets/kek_root":     []byte(markerValue + "-root"),
		"secrets/kek_sms_cred": []byte(keyText("sms_cred", 1, 2)),
		"secrets/stray_file":   []byte(markerValue + "-stray"),
		"compose.env":          []byte("CTRLZ_FOO=from-object\nCTRLZ_ENV_FILE=/evil\nUNLISTED_KEY=1\n"),
		"backup/sign.key":      []byte(markerValue + "-sign"),
		"backup/odd.txt":       []byte("x"),
	})}
}

// TestPlaceSecretsOnANewServerPlacesOnlyTheList (9.13 item 17): a new server gets the listed files, never kek_root, a file no Compose service names or a
// compose.env line the install owns, and the output names files and shows no byte. Mutation: placing every secrets/ entry fails the kek_root and stray_file
// checks; letting the object's compose.env win fails the CTRLZ_ENV_FILE check.
func TestPlaceSecretsOnANewServerPlacesOnlyTheList(t *testing.T) {
	r := newSecretsRig(t)
	r.setOpen(fullSet(), 9)
	mode, missing, err := r.h.SecretsMode(context.Background(), State{})
	if err != nil || mode != SecretsNew || len(missing) != 0 {
		t.Fatalf("mode %q missing %v err %v", mode, missing, err)
	}
	pl, err := r.h.PlaceSecrets(context.Background(), State{}, mode)
	if err != nil {
		t.Fatal(err)
	}
	if pl.Line != 9 || pl.Files != 4 { // pg_super, kek_sms_cred, compose.env, backup/sign.key
		t.Fatalf("placed %+v", pl)
	}
	for _, n := range []string{"pg_super", "kek_sms_cred"} {
		if _, err := os.Stat(filepath.Join(r.cfg.Dir, n)); err != nil {
			t.Errorf("%s was not placed: %v", n, err)
		}
	}
	for _, n := range []string{"kek_root", "stray_file"} {
		if _, err := os.Lstat(filepath.Join(r.cfg.Dir, n)); err == nil {
			t.Errorf("%s was placed", n)
		}
	}
	got, _ := os.ReadFile(r.cfg.ComposeEnv)
	if !strings.Contains(string(got), "CTRLZ_FOO=from-object") || strings.Contains(string(got), "evil") || strings.Contains(string(got), "UNLISTED") {
		t.Errorf("compose.env: %q", got)
	}
	if _, err := os.Stat(filepath.Join(r.cfg.Conf, "sign.key")); err != nil {
		t.Errorf("sign.key of an empty backup directory was not placed: %v", err)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(filepath.Join(r.cfg.Dir, "pg_super")); fi.Mode().Perm() != 0o444 {
			t.Errorf("secret file mode %v", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(r.cfg.Dir); fi.Mode().Perm() != 0o700 {
			t.Errorf("secrets directory mode %v", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(filepath.Join(r.cfg.Conf, "sign.key")); fi.Mode().Perm() != 0o600 {
			t.Errorf("sign.key mode %v", fi.Mode().Perm())
		}
	}
	say := r.out.String()
	if strings.Contains(say, markerValue) || strings.Contains(say, "evil") {
		t.Fatalf("the output shows a value: %q", say)
	}
	if !strings.Contains(say, "secrets/kek_root") || !strings.Contains(say, "secrets/stray_file") {
		t.Errorf("the files that were left out are not named: %q", say)
	}
}

// TestPlaceSecretsLeavesTheHostNamesOfThisServer: the object of a release install holds CLAIM_HOST beside the panel host, and both are
// lines the install wrote for that server. This host keeps its own, and neither is listed as left out: that list is where an operator
// looks for a foreign or changed entry of the object. Mutation: drop CLAIM_HOST from hostops.InstallOwnedEnvKeys.
func TestPlaceSecretsLeavesTheHostNamesOfThisServer(t *testing.T) {
	r := newSecretsRig(t)
	const host = "CTRLZ_PANEL_HOST=panel.new.example\nCLAIM_HOST=verify.new.example\n"
	wf(t, r.cfg.ComposeEnv, host, 0o644)
	r.setOpen(&SecretsSet{Entries: entriesOf(map[string][]byte{"compose.env": []byte("CTRLZ_PANEL_HOST=panel.old.example\nCLAIM_HOST=verify.old.example\n")})}, 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(r.cfg.ComposeEnv); err != nil || string(got) != host {
		t.Errorf("compose.env: %q (%v)", got, err)
	}
	if say := r.out.String(); strings.Contains(say, "left out") {
		t.Errorf("a line the install owns is listed as left out: %q", say)
	}
}

// TestPlaceSecretsNeverOverwritesALiveBackupKey: a sign.key that is present is the live key; a repeat of the placing keeps it. Mutation: writing
// backup/ files without the Lstat fails this test.
func TestPlaceSecretsNeverOverwritesALiveBackupKey(t *testing.T) {
	r := newSecretsRig(t)
	wf(t, filepath.Join(r.cfg.Conf, "sign.key"), "live-key-bytes", 0o600)
	r.setOpen(fullSet(), 9)
	if _, err := r.h.PlaceSecrets(context.Background(), State{}, SecretsReplace); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.Conf, "sign.key"))
	if string(b) != "live-key-bytes" {
		t.Fatalf("sign.key was replaced by %q", b)
	}
}

// TestSecretsLiveServerWithoutTheFlagPlacesNothingAndRefusesMissingFiles (9.6 step 1): a live server with a file the Compose file names missing is
// refused, with the name and the pointer to --secrets; with every file there it places nothing, and the object is never opened. Mutation: placing
// in live mode fails the Open call; not refusing fails the first half.
func TestSecretsLiveServerWithoutTheFlagPlacesNothingAndRefusesMissingFiles(t *testing.T) {
	r := newSecretsRig(t)
	wf(t, filepath.Join(r.cfg.Dir, "pg_super"), "live", 0o444)
	r.cfg.Open = func(context.Context) (*SecretsSet, catalog.Line, error) {
		t.Error("the object was opened on a live server without --secrets")
		return nil, catalog.Line{}, os.ErrNotExist
	}
	r.h.Secrets = r.cfg
	cfg := Config{Ops: t.TempDir(), Host: r.h}
	st := State{Step: 3}
	if err := Save(Path(cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	err := cfg.placeSecrets(context.Background(), &st, nil)
	if err == nil || !strings.Contains(err.Error(), "policy_key") || !strings.Contains(err.Error(), "--secrets") {
		t.Fatalf("a missing file: %v", err)
	}
	wf(t, filepath.Join(r.cfg.Dir, "policy_key"), "live", 0o444)
	if err := cfg.placeSecrets(context.Background(), &st, nil); err != nil {
		t.Fatalf("every file present: %v", err)
	}
	if st.Secrets || hasFlag(st.Flags, "secrets") {
		t.Fatalf("a live server without --secrets recorded a placing: %+v", st)
	}
}

// TestSecretsNewServerSavesTheFlagBeforePlacing: the flag word `secrets` is in restore.json before the first file lands, so a run killed in the
// middle goes on in replace mode and the restore line names the placing. Mutation: saving the flag after the placing fails the check made inside Open.
func TestSecretsNewServerSavesTheFlagBeforePlacing(t *testing.T) {
	r := newSecretsRig(t)
	cfg := Config{Ops: t.TempDir(), Host: r.h}
	st := State{Step: 3}
	if err := Save(Path(cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	r.cfg.Open = func(context.Context) (*SecretsSet, catalog.Line, error) {
		got, err := Load(Path(cfg.Ops))
		if err != nil || !hasFlag(got.Flags, "secrets") {
			t.Errorf("the flag was not saved before the placing: %+v %v", got, err)
		}
		return fullSet(), catalog.Line{N: 3, Kind: catalog.KindSecrets}, nil
	}
	r.h.Secrets = r.cfg
	if err := cfg.placeSecrets(context.Background(), &st, nil); err != nil {
		t.Fatal(err)
	}
	got, _ := Load(Path(cfg.Ops))
	if !got.Secrets || got.SecretsLine != 3 {
		t.Fatalf("restore.json after the placing: %+v", got)
	}
}

// TestKeyLinesPutBackFromAnOlderObject: a number that rows name and the live file lacks, below the newest line, comes back from the newest object that has
// it; the output names domain and counts and never a key. Mutation: looking oldest first fails the order check; replacing the file instead of adding a line fails
// the newest-line check.
func TestKeyLinesPutBackFromAnOlderObject(t *testing.T) {
	r := newSecretsRig(t)
	wf(t, filepath.Join(r.cfg.Dir, "kek_user_totp"), keyText("user_totp", 2, 3), 0o644)
	r.h.Lines = []catalog.Line{{N: 4, Kind: catalog.KindSecrets}, {N: 2, Kind: catalog.KindSecrets}}
	var opened []int64
	r.cfg.OpenLine = func(_ context.Context, l catalog.Line) (*SecretsSet, error) {
		opened = append(opened, l.N)
		if l.N == 4 {
			return &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/kek_user_totp": []byte(keyText("user_totp", 2, 3))})}, nil
		}
		return &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/kek_user_totp": []byte(keyText("user_totp", 1, 2))})}, nil
	}
	r.h.Secrets = r.cfg
	r.h.Run.(*scriptRunner).psql = func(s string) (string, error) {
		if !strings.Contains(s, "get_byte") {
			return "", nil
		}
		return "kn|user_totp|users.totp_secret_ct|1|4\nkn|user_totp|users.totp_secret_ct|3|9\n", nil
	}
	n, err := r.h.RestoreKeyLines(context.Background())
	if err != nil || n != 1 {
		t.Fatalf("put back %d, %v", n, err)
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "kek_user_totp"))
	if !strings.Contains(string(b), keyLineText(1)) {
		t.Fatalf("number 1 is not back as the object has it: %q", b)
	}
	if !strings.Contains(string(b), keyLineText(3)) || !strings.Contains(string(b), keyLineText(2)) {
		t.Error("a line of the live file was lost")
	}
	if len(opened) != 2 || opened[0] != 4 || opened[1] != 2 {
		t.Errorf("objects were looked in %v, want newest first", opened)
	}
	say := r.out.String()
	if !strings.Contains(say, "user_totp") || !strings.Contains(say, "`sudo ctrlz rekey user_totp`") || strings.Contains(say, keyLineText(1)[2:]) {
		t.Errorf("output: %q", say)
	}
	// a repeat finds the number there and puts nothing back
	if n, err := r.h.RestoreKeyLines(context.Background()); err != nil || n != 0 {
		t.Fatalf("repeat: %d %v", n, err)
	}
}

// TestKeyLinesAboveTheNewestAreNotPlacedAndAMissingOneIsPrinted: a number above the newest line would change which key seals new values, so it is printed and
// the file is not touched. A number no object holds is printed and fails nothing. Mutation: placing a higher number fails the file comparison.
func TestKeyLinesAboveTheNewestAreNotPlacedAndAMissingOneIsPrinted(t *testing.T) {
	r := newSecretsRig(t)
	orig := keyText("user_totp", 2, 3)
	wf(t, filepath.Join(r.cfg.Dir, "kek_user_totp"), orig, 0o444)
	r.h.Lines = []catalog.Line{{N: 4, Kind: catalog.KindSecrets}}
	r.cfg.OpenLine = func(context.Context, catalog.Line) (*SecretsSet, error) {
		return &SecretsSet{Entries: entriesOf(map[string][]byte{"secrets/kek_user_totp": []byte(keyText("user_totp", 2, 5))})}, nil
	}
	r.h.Secrets = r.cfg
	r.h.Run.(*scriptRunner).psql = func(string) (string, error) {
		return "kn|user_totp|users.totp_secret_ct|5|1\nkn|user_totp|users.totp_secret_ct|1|2\n", nil
	}
	n, err := r.h.RestoreKeyLines(context.Background())
	if err != nil || n != 0 {
		t.Fatalf("put back %d, %v", n, err)
	}
	b, _ := os.ReadFile(filepath.Join(r.cfg.Dir, "kek_user_totp"))
	if string(b) != orig {
		t.Fatalf("the key file changed: %q", b)
	}
	if !strings.Contains(r.out.String(), "above the newest") || !strings.Contains(r.out.String(), "no secrets object holds it") {
		t.Errorf("output: %q", r.out.String())
	}
}

// TestSealedColumnsCoverEveryCTColumn holds the key-line table to restore.yaml: a new `_ct` column fails here until it is in the table or excluded with a reason.
// Mutation: dropping a row of SealedColumns fails the "not in the table" check.
func TestSealedColumnsCoverEveryCTColumn(t *testing.T) {
	pl, err := facts.LoadPlacement()
	if err != nil {
		t.Fatal(err)
	}
	in := map[string]bool{}
	for _, c := range SealedColumns() {
		in[c.Table+"."+c.Column] = true
		tb, ok := pl.Tables[c.Table]
		if !ok {
			t.Errorf("%s: no such table in restore.yaml", c.Table)
			continue
		}
		if _, ok := tb.Columns[c.Column]; !ok {
			t.Errorf("%s.%s: no such column in restore.yaml", c.Table, c.Column)
		}
	}
	ex := SealedExcluded()
	var names []string
	for tn, tb := range pl.Tables {
		for cn := range tb.Columns {
			if strings.HasSuffix(cn, "_ct") {
				names = append(names, tn+"."+cn)
			}
		}
	}
	sort.Strings(names)
	for _, n := range names {
		_, excluded := ex[n]
		switch {
		case in[n] && excluded:
			t.Errorf("%s is both in the table and excluded", n)
		case !in[n] && !excluded:
			t.Errorf("%s is a _ct column that is not in the key-line table and has no exclusion", n)
		}
	}
	for n, why := range ex {
		if why == "" {
			t.Errorf("%s: an exclusion needs its reason", n)
		}
	}
}

// TestPurgeCutoffIsTheEarlierOfBaseAndCHSet (9.6 step 9). Mutation: using the base start alone fails the "older set" row.
func TestPurgeCutoffIsTheEarlierOfBaseAndCHSet(t *testing.T) {
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	older := catalog.Line{Kind: catalog.KindClickHouse, Time: "2026-11-30T03:00:00Z"}
	newer := catalog.Line{Kind: catalog.KindClickHouse, Time: "2026-12-01T10:30:00Z"}
	olderT := time.Date(2026, 11, 30, 3, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		name string
		ch   *catalog.Line
		want time.Time
	}{
		{"no ClickHouse", nil, base.Add(-time.Hour)},
		{"a set older than the base", &older, olderT.Add(-time.Hour)},
		{"a set newer than the base", &newer, base.Add(-time.Hour)},
	} {
		got, err := PurgeCutoff(base, c.ch)
		if err != nil || !got.Equal(c.want) {
			t.Errorf("%s: %v %v, want %v", c.name, got, err, c.want)
		}
	}
	if _, err := PurgeCutoff(base, &catalog.Line{Kind: catalog.KindClickHouse}); err == nil {
		t.Error("a set with no time was accepted")
	}
}

// TestRestoreOthersUsesThePinnedCHLine (9.13 item 17): step 9 restores the line that restore.json names even when a newer set was written meanwhile,
// and the purge cutoff names that set's time. Mutation: choosing the newest again at the time of the swap fails the line check.
func TestRestoreOthersUsesThePinnedCHLine(t *testing.T) {
	h, r := newHost(t)
	h.Lines = []catalog.Line{
		{N: 1, Kind: catalog.KindBase, StartTime: "2026-12-01T10:00:00Z"},
		{N: 2, Kind: catalog.KindClickHouse, Time: "2026-11-30T03:00:00Z"},
		{N: 3, Kind: catalog.KindClickHouse, Time: "2026-12-01T09:00:00Z"},
	}
	var got []int64
	h.ClickHouse = func(_ context.Context, l catalog.Line) error { got = append(got, l.N); return nil }
	var script string
	r.psql = func(s string) (string, error) { script = s; return "", nil }
	st := State{BaseLine: 1, Flags: []string{"clickhouse"}, CHLine: 2, StoppedAt: "2026-12-01T10:07:31Z"}
	if err := h.RestoreOthers(context.Background(), st); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0] != 2 {
		t.Fatalf("restored lines %v, want the pinned 2", got)
	}
	// The pinned set's hours, from the margin before it to the stop, in whole buckets. Mutation: marking from the base's start, or from the newest set,
	// leaves the day between them reading as quiet.
	if want := "generate_series('2026-11-30 02:00:00+00'::timestamptz, '2026-12-01 10:05:00+00'::timestamptz, interval '5 minutes')"; !strings.Contains(script, want) {
		t.Errorf("the gap is not marked from the set to the stop: %s", script)
	}
	if !strings.Contains(script, "2026-11-30 02:00:00+00") {
		t.Fatalf("the cutoff is not an hour before the older set: %s", script)
	}
	// the chooser: the newest set at or before the target
	if n, err := h.ChooseCH(State{To: "2026-12-01T09:30:00Z"}); err != nil || n != 3 {
		t.Fatalf("chose %d, %v", n, err)
	}
	if n, err := h.ChooseCH(State{To: "2026-12-01T08:00:00Z"}); err != nil || n != 2 {
		t.Fatalf("chose %d, %v", n, err)
	}
	if _, err := h.ChooseCH(State{To: "2026-11-01T00:00:00Z"}); err == nil {
		t.Fatal("a target before every set chose one")
	}
}

// TestStep9PinsTheCHLineBeforeTheSwap: Run saves CHLine before RestoreOthers is called. Mutation: pinning inside RestoreOthers fails the disk check.
func TestStep9PinsTheCHLineBeforeTheSwap(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, []string{"clickhouse"})
	if err != nil {
		t.Fatal(err)
	}
	ch := &chPinHost{fakeHost: r.host, ops: r.cfg.Ops}
	r.cfg.Host = ch
	if err := r.cfg.Run(ctx, p, r.lines); err != nil {
		t.Fatal(err)
	}
	if ch.sawCHLine != 77 {
		t.Fatalf("RestoreOthers saw CHLine %d, want the pinned 77", ch.sawCHLine)
	}
}

type chPinHost struct {
	*fakeHost
	ops       string
	sawCHLine int64
}

func (h *chPinHost) ChooseCH(State) (int64, error) { return 77, nil }
func (h *chPinHost) RestoreOthers(_ context.Context, st State) error {
	disk, err := Load(Path(h.ops))
	if err != nil || disk.CHLine != 77 {
		h.t.Errorf("restore.json held %+v before the swap (%v)", disk, err)
	}
	h.sawCHLine = st.CHLine
	return nil
}

// TestTheVersionSeamAnswersNotBuiltBeforeAnythingIsTouched: restore.json with a release and a Host that cannot switch stops at the start of step 4,
// before the placing or the extract. Mutation: calling the seam after the extract fails the data-directory check.
func TestTheVersionSeamAnswersNotBuiltBeforeAnythingIsTouched(t *testing.T) {
	r := newRunRig(t)
	ctx := context.Background()
	p, err := r.cfg.Start(ctx, r.in, nil)
	if err != nil {
		t.Fatal(err)
	}
	st, _ := Load(Path(r.cfg.Ops))
	st.Release = "1.1.0"
	if err := Save(Path(r.cfg.Ops), st); err != nil {
		t.Fatal(err)
	}
	err = r.cfg.Run(ctx, p, r.lines)
	if err == nil || !strings.Contains(err.Error(), "not built yet") || !strings.Contains(err.Error(), "step 4") {
		t.Fatalf("run: %v", err)
	}
	if _, serr := os.Lstat(filepath.Join(r.host.data, "PG_VERSION")); serr == nil {
		t.Fatal("the base was extracted")
	}
	if got, _ := Load(Path(r.cfg.Ops)); got.Step != 3 {
		t.Fatalf("step %d", got.Step)
	}
}

// TestCopyCatalogOnlyWhenTheServerHasNone: a new server's repository gets the verified catalog files, and a repository that has a line is left as it is.
// Mutation: dropping the "has files" check fails the second copy.
func TestCopyCatalogOnlyWhenTheServerHasNone(t *testing.T) {
	from, to := t.TempDir(), t.TempDir()
	lines, rows := gapLines(t, 3)
	wf(t, filepath.Join(from, "catalog-202611.jsonl"), rows[0], 0o640)
	wf(t, filepath.Join(from, "catalog-202612.jsonl"), rows[1]+rows[2], 0o640)
	n, _, err := copyCatalog(from, to, lines, false)
	if err != nil || n != 2 {
		t.Fatalf("copied %d, %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "catalog-202612.jsonl")); string(b) != rows[1]+rows[2] {
		t.Fatalf("copy: %q", b)
	}
	wf(t, filepath.Join(to, "catalog-202612.jsonl"), "server\n", 0o640)
	if n, _, err := copyCatalog(from, to, lines, false); err != nil || n != 0 {
		t.Fatalf("second copy %d, %v", n, err)
	}
	if b, _ := os.ReadFile(filepath.Join(to, "catalog-202612.jsonl")); string(b) != "server\n" {
		t.Fatalf("the server's file was replaced: %q", b)
	}
	if n, _, err := copyCatalog(from, from, lines, false); err != nil || n != 0 {
		t.Fatalf("same directory: %d %v", n, err)
	}
}

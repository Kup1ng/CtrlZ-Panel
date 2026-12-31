package rehearse

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
	"github.com/Kup1ng/CtrlZ-Shared/blob"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// Checks 3, 5 (second half), 6 and 9 of p7-admin-ops 9.10 as built in 9.13 item 17. Every one answers numbers and words, never a value of a row: what a check
// reads from the rehearsal stays in this process and is wiped or dropped with it.

// migrateAndReach is check 3: the rehearsal database is started with a socket and run-only passwords, bootstrap-repair runs, and the installed release's own
// `migrate` runs as a one-off against it (which ends with CheckReach, so a role that cannot reach what it should fails here and not in production). The
// recovered schema must already be at, or be brought to, the release's last migration.
func (r *RealRig) migrateAndReach(ctx context.Context) (map[string]int, error) {
	if err := r.Host.RehearsalStart(ctx); err != nil {
		return nil, err
	}
	if err := r.Host.RehearsalRun(ctx, "migrate", nil); err != nil {
		return nil, err
	}
	out, err := r.Host.ScratchRun(ctx, sqlMigration)
	if err != nil {
		return nil, err
	}
	var v int
	for _, ln := range strings.Split(out, "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(ln), "mig|"); ok {
			v, _ = strconv.Atoi(s)
		}
	}
	facts := map[string]int{"migration": v}
	if v == 0 {
		return facts, errors.New("the rehearsal database has no migration after the release's migrate ran")
	}
	return facts, nil
}

// auditRow is an audit_log id with its entry hash, in lower-case hex.
type auditRow struct {
	id   int64
	hash string
}

// factsSource gives check 5's second half the facts it replays, from exactly one source (J4): the live database on a host that has a panel, or the recovery to
// the end of the copy's WAL on a machine that has none. A rig with neither answers ErrPartial, as before, and a rig with both is a mistake of the code that wired it.
func (r *RealRig) factsSource(ctx context.Context, into map[string]int) (*facts.Facts, error) {
	tail := r.Tail != nil || r.TailErr != nil
	switch {
	case r.Live != nil && tail:
		return nil, errors.New("the rig has two facts sources")
	case r.Live != nil:
		return facts.Take(ctx, r.Live)
	case tail:
		if r.TailErr != nil {
			return nil, fmt.Errorf("the recovery to the end of the WAL cannot be planned: %w", r.TailErr)
		}
		if r.tailErr != nil {
			return nil, fmt.Errorf("the recovery to the end of the copy's WAL did not give its facts: %w", r.tailErr)
		}
		if r.tailFacts == nil {
			return nil, errors.New("the recovery to the end of the copy's WAL gave no facts: check 2 did not run it")
		}
		into["facts_from_tail"] = 1
		into["tail_seconds"] = r.tailSeconds
		return r.tailFacts, nil
	}
	return nil, partial(WhyNoSource, "the rig has no source of facts")
}

// factsAuditRows is the audit_log rows of the facts by id, and the lowest and highest id.
func factsAuditRows(f *facts.Facts) (rows map[int64]string, lo, hi int64) {
	rows = map[int64]string{}
	for _, row := range f.Rows["audit_log"] {
		var a struct {
			ID   int64  `json:"id"`
			Hash string `json:"entry_hash"`
		}
		if json.Unmarshal(row, &a) != nil || a.ID <= 0 {
			continue
		}
		rows[a.ID] = strings.ToLower(strings.TrimPrefix(a.Hash, `\x`))
		if lo == 0 || a.ID < lo {
			lo = a.ID
		}
		hi = max(hi, a.ID)
	}
	return rows, lo, hi
}

// replayFacts is the second half of check 5: the facts (of the live database, or of a recovery to the end of the copy's WAL; factsSource) are replayed into the
// rehearsal with replay.sql and no flag, and the rehearsal's audit_log must then hold every row of the facts above the restored head with the same hash, and the
// facts' own head (J4). A row that the replay did not append (the chain did not follow) is a row missing here. judgeBefore says first whether these facts can
// judge this target at all.
func (r *RealRig) replayFacts(ctx context.Context, into map[string]int) error {
	f, err := r.factsSource(ctx, into)
	if err != nil {
		return err
	}
	head, err := r.auditHead(ctx)
	if err != nil {
		return err
	}
	r.facts = f // check 9 restarts the log from them, also after a partial 5
	rows, lo, hi := factsAuditRows(f)
	if err := r.judgeBefore(head, rows, lo, hi); err != nil {
		return err
	}
	if _, err := facts.Replay(ctx, r.Host.ScratchScripter(), f, facts.Options{}); err != nil {
		return fmt.Errorf("the replay of the facts failed on the rehearsal: %w", err)
	}
	want := map[int64]string{}
	for id, h := range rows {
		if id > head.id {
			want[id] = h
		}
	}
	into["replay_rows"] = len(want)
	have := map[int64]string{}
	if len(want) > 0 {
		out, err := r.Host.ScratchRun(ctx, sqlAuditAbove(head.id))
		if err != nil {
			return err
		}
		for _, ln := range strings.Split(out, "\n") {
			if k, v, ok := strings.Cut(strings.TrimSpace(ln), "|"); ok {
				if id, perr := strconv.ParseInt(k, 10, 64); perr == nil {
					have[id] = strings.ToLower(v)
				}
			}
		}
	}
	wrong := 0
	for id, h := range want {
		if have[id] != h {
			wrong++
		}
	}
	into["replay_missing"] = wrong
	if wrong > 0 {
		return fmt.Errorf("%d audit rows of the facts are not in the rehearsal's chain after the replay", wrong)
	}
	// "It holds their head": the highest row of the facts is in the rehearsal with the facts' hash. Above the restored head it was just compared; at the restored
	// head (a target that is the end) judgeBefore compared it.
	into["head_held"] = 1
	return nil
}

// judgeBefore is the first part of the judgement of check 5's replay, before anything is replayed (J4, 9.13 item 20). head is the rehearsal's highest audit row.
// Facts that cannot judge this target are `partial`, which is not a fault of the copy: they hold no audit row, or begin above the restored head (the target is older
// than the 36 days the facts hold), or the restored head lies in a part of the chain that a LATER restore cut away and the facts do not hold it with the same hash
// (the target is on a branch the end of the WAL does not have; a --to on the newest timeline can be judged, and a head the facts hold with its own hash is on that
// timeline whatever ids a restore once cut). A head that the facts hold with another hash outside a cut, or an end of the WAL that is behind the target, is `failed`.
func (r *RealRig) judgeBefore(head auditRow, rows map[int64]string, lo, hi int64) error {
	h, held := rows[head.id]
	held = held && head.id > 0
	switch {
	case len(rows) == 0:
		return partial(WhyNoRows, "the facts hold no audit row to judge by")
	case lo > head.id:
		return partial(WhyOlder, "the target is older than the facts (they begin above its audit head)")
	case !(held && h == head.hash) && r.cutAt(head.id):
		return partial(WhyCut, "the target lies on a branch that a later restore cut away")
	}
	if held && h != head.hash {
		return errors.New("the facts hold the restored audit head with another hash: the end of the WAL is not a continuation of the target")
	}
	if hi < head.id {
		return errors.New("the end of the copy's WAL is behind the target: the facts end below the restored audit head")
	}
	return nil
}

// auditHead is the highest audit row the recovery has, the point above which the replay must bring the facts' rows.
func (r *RealRig) auditHead(ctx context.Context) (auditRow, error) {
	out, err := r.Host.ScratchRun(ctx, sqlAuditHead)
	if err != nil {
		return auditRow{}, err
	}
	for _, ln := range strings.Split(out, "\n") {
		if s, ok := strings.CutPrefix(strings.TrimSpace(ln), "head|"); ok {
			idText, hash, _ := strings.Cut(s, "|")
			id, perr := strconv.ParseInt(idText, 10, 64)
			if perr != nil {
				return auditRow{}, errors.New("the rehearsal did not answer its audit head")
			}
			return auditRow{id: id, hash: strings.ToLower(hash)}, nil
		}
	}
	return auditRow{}, errors.New("the rehearsal did not answer its audit head")
}

// sealedProbe says how to open the newest value of one sealed column: the columns that name its row (the context of the seal) and the domain whose key file
// opens it. The context is built by the same keyring constructors that the writing packages use, and a test holds each one against the real function.
type sealedProbe struct {
	table, col, domain string
	ids                []string // uuid columns of the row's identity, in order
	parts              []string // text columns that follow the ids in the context
	digest             string   // otp_challenges: the code hash column, which names the row
}

func sealedProbes() []sealedProbe {
	return []sealedProbe{
		{table: "endpoints", col: "doh_token_ct", domain: keyring.DomainDOHToken, ids: []string{"id"}},
		{table: "endpoints", col: "claim_link_ct", domain: keyring.DomainDOHToken, ids: []string{"id"}},
		{table: "users", col: "totp_secret_ct", domain: keyring.DomainUserTOTP, ids: []string{"tenant_id", "id"}},
		{table: "admin_users", col: "totp_secret_ct", domain: keyring.DomainAdminTOTP, ids: []string{"id"}},
		{table: "otp_challenges", col: "delivery_ct", domain: keyring.DomainOTPDelivery, parts: []string{"phone_e164", "purpose"}, digest: "code_hash"},
		{table: "sms_gateways", col: "credentials_ct", domain: keyring.DomainSMSCred, ids: []string{"id"}, parts: []string{"provider"}},
		{table: "sms_gateways", col: "credentials_pending_ct", domain: keyring.DomainSMSCred, ids: []string{"id"}, parts: []string{"provider"}},
		{table: "sms_outbox", col: "params_ct", domain: keyring.DomainSMSCred, ids: []string{"id"}, parts: []string{"phone_e164"}},
	}
}

// sql reads the value with the highest key number of the column (the newest seal) and the columns of its context, as one bar-separated line of hex and text.
func (p sealedProbe) sql() string {
	cols := []string{"encode(" + p.col + ", 'hex')"}
	for _, c := range p.ids {
		cols = append(cols, c+"::text")
	}
	for _, c := range p.parts {
		cols = append(cols, c)
	}
	if p.digest != "" {
		cols = append(cols, "encode("+p.digest+", 'hex')")
	}
	one := func(tag, dir string) string {
		return fmt.Sprintf("SELECT '%s|%s.%s|' || concat_ws('|', %s) FROM ctrlz.%s WHERE %s IS NOT NULL AND length(%s) >= 5 ORDER BY get_byte(%s, 3) * 256 + get_byte(%s, 4) %s LIMIT 1;\n",
			tag, p.table, p.col, strings.Join(cols, ", "), p.table, p.col, p.col, p.col, p.col, dir)
	}
	// The newest seal is what the newest key opens. The oldest is the value that only a key line put back by step 8 opens, so the case that step exists for
	// (rows that name an older key than the newest file) is judged too, and not only the rows that the newest line seals.
	return one("v", "DESC") + one("o", "ASC")
}

// requiredKeyDomains are the domains whose key file a restored server needs: every domain but cert_wrap, which is reserved for P6 and has no Compose secret.
func requiredKeyDomains() []string {
	var out []string
	for _, d := range keyring.Domains() {
		if d != keyring.DomainCertWrap {
			out = append(out, d)
		}
	}
	return out
}

func openedAny(facts map[string]int) bool {
	for k, v := range facts {
		if strings.HasPrefix(k, "opened_") && v > 0 {
			return true
		}
	}
	return false
}

// secretsOpen is check 6: for each key domain of the key-line table the newest sealed value is read from the rehearsal and opened in memory with the kek_ files
// of the newest `secrets` object, the key lines that step 8 would put back included. It records opened or failed per domain and never the value. A domain with
// no value has nothing to open and counts as `none`.
func (r *RealRig) secretsOpen(ctx context.Context) (map[string]int, error) {
	kn, err := r.Host.ScratchRun(ctx, restore.KeyNumbersSQL())
	if err != nil {
		return nil, err
	}
	files, wipe, err := r.Host.RehearsalKeyFiles(ctx, kn)
	if err != nil {
		return nil, err
	}
	defer wipe()
	ring, err := keyring.LoadTexts(files)
	if err != nil {
		return nil, errors.New("a key file of the newest secrets object does not read")
	}
	// A domain with no sealed column (the two MAC keys and the invite key) has nothing in the database to open, so its key file is judged by its presence and
	// by the parse above: a missing or damaged kek_auth_mac passes every value probe and fails every OTP code and invite link of the restored server.
	var absent []string
	for _, d := range requiredKeyDomains() {
		if _, ok := files[d]; !ok {
			absent = append(absent, d)
		}
	}
	if len(absent) > 0 {
		sort.Strings(absent)
		return map[string]int{"missing_key_files": len(absent)}, fmt.Errorf("the newest secrets object has no key file for: %s", strings.Join(absent, ", "))
	}
	probes := sealedProbes()
	out, err := r.Host.ScratchRun(ctx, sqlSealedProbes())
	if err != nil {
		return nil, err
	}
	rows, oldest := probeLines(out)
	facts := map[string]int{}
	var failed []string
	for _, p := range probes {
		key := p.table + "." + p.col
		f, ok := rows[key]
		if !ok {
			facts["none_"+p.domain]++
			continue
		}
		if err := openProbe(ring, p, f); err != nil {
			facts["failed_"+p.domain]++
			failed = append(failed, key)
			continue
		}
		facts["opened_"+p.domain]++
		// The oldest seal of the column, when it is another value than the newest: it opens only with the line that step 8 put back.
		if o, ok := oldest[key]; ok && o[0] != f[0] {
			if err := openProbe(ring, p, o); err != nil {
				facts["failed_"+p.domain]++
				failed = append(failed, key+" (oldest key number)")
				continue
			}
			facts["opened_old_"+p.domain]++
		}
	}
	if len(failed) > 0 {
		sort.Strings(failed)
		return facts, fmt.Errorf("values that did not open with the key files of the newest secrets object: %s", strings.Join(failed, ", "))
	}
	if !openedAny(facts) {
		// A database with no sealed value gives this check nothing to open. That is not a pass: the record is never good on it.
		return facts, fmt.Errorf("%w: the rehearsal database holds no sealed value to open", ErrPartial)
	}
	return facts, nil
}

// probeLines reads the answer of the probe query: a line "v|table.col|..." is the newest value of the column and "o|table.col|..." the oldest. It is a
// function of the answer, and not a pair of maps filled in place, so that the keyring lint sees the values opened below as read from the database and
// not as constants.
func probeLines(out string) (newest, oldest map[string][]string) {
	newest, oldest = map[string][]string{}, map[string][]string{}
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		if rest, ok := strings.CutPrefix(ln, "v|"); ok {
			k, v, _ := strings.Cut(rest, "|")
			newest[k] = strings.Split(v, "|")
		} else if rest, ok := strings.CutPrefix(ln, "o|"); ok {
			k, v, _ := strings.Cut(rest, "|")
			oldest[k] = strings.Split(v, "|")
		}
	}
	return newest, oldest
}

// openProbe opens one value and wipes it. Nothing of the plaintext is kept or returned.
func openProbe(ring *keyring.Ring, p sealedProbe, f []string) error {
	ct, err := hex.DecodeString(f[0])
	if err != nil {
		return errors.New("a sealed value did not read")
	}
	plain, err := openRow(ring, p, f[1:], ct)
	if err != nil {
		return err
	}
	plain.Wipe()
	return nil
}

// openRow opens ct under the context of its row. The ring is called in one place per shape of context, each with an AAD function, because the
// lint of the sealed columns (TestEverySealBindsAnAADFunction) takes only a call of one as the context of Open: a context kept in a variable that
// the branches assign in turn is a context the lint cannot tell from a constant. f holds the columns of the row's identity after the sealed value.
func openRow(ring *keyring.Ring, p sealedProbe, f []string, ct []byte) (secret.Bytes, error) {
	if p.digest != "" {
		// phone, purpose, then the code hash that names the row.
		h, herr := hex.DecodeString(f[len(f)-1])
		if herr != nil || len(f) != 3 {
			return secret.Bytes{}, errors.New("a sealed value's row did not read")
		}
		return ring.Open(p.domain, digestAAD(h, f[0], f[1]), ct)
	}
	ids, perr := parseIDs(f[:len(p.ids)])
	if perr != nil {
		return secret.Bytes{}, perr
	}
	parts := f[len(p.ids):]
	switch {
	case p.col == "claim_link_ct" && len(ids) == 1:
		return ring.Open(p.domain, rowPartAAD(ids[0], "claim_link"), ct)
	case len(ids) == 1 && len(parts) == 0:
		return ring.Open(p.domain, rowAAD(ids[0]), ct)
	case len(ids) == 1 && len(parts) == 1:
		return ring.Open(p.domain, rowPartAAD(ids[0], parts[0]), ct)
	case len(ids) == 2 && len(parts) == 0:
		return ring.Open(p.domain, tenantRowAAD(ids[0], ids[1]), ct)
	}
	return secret.Bytes{}, errors.New("a sealed value's row has a shape no probe knows")
}

// The four contexts of the probes, one per shape, built by the one construction every writer uses (keyring.RowContext, keyring.DigestContext). A test
// holds each against the writing package's own function (TestOpenProbeContextsMatchTheWriters), so a writer that changes its context fails here.
func rowAAD(id uuid.UUID) keyring.Context { return keyring.RowContext([]uuid.UUID{id}) }
func rowPartAAD(id uuid.UUID, part string) keyring.Context {
	return keyring.RowContext([]uuid.UUID{id}, part)
}
func tenantRowAAD(tenant, row uuid.UUID) keyring.Context {
	return keyring.RowContext([]uuid.UUID{tenant, row})
}
func digestAAD(digest []byte, phone, purpose string) keyring.Context {
	return keyring.DigestContext(digest, phone, purpose)
}

// restartLog is the first half of check 9: the log restart of 9.8 on the rehearsal, with the floor of the facts and the catalog.
func (r *RealRig) restartLog(ctx context.Context) (map[string]int, error) {
	// A rig with a facts source (the live database, or the recovery to the end of the copy's WAL) restarts from what check 5 read, and a missing one means 5 did
	// not get there. A rig with none (a test, a caller that wired neither) uses no pinned facts (nil), which facts.RestartLog supports for a restore on a new server.
	if r.facts == nil && (r.Live != nil || r.Tail != nil || r.TailErr != nil) {
		return nil, errors.New("check 9 has no facts: check 5 did not read them")
	}
	restoredTo := ""
	if !r.Target.IsZero() {
		restoredTo = r.Target.UTC().Format("2006-01-02T15:04:05Z")
	}
	floor, err := facts.RestartLog(ctx, r.Host.ScratchScripter(), r.facts, restore.CatalogConfigSeq(r.Lines), restoredTo)
	if err != nil {
		return nil, err
	}
	r.floor = floor
	return map[string]int{"floor": int(min(floor, 1<<31-1))}, nil
}

// restartAndRead is check 9: the restart script, then the release's compiler as a one-off (`--restart-once`, exit 0 once the flag is clear), then the host
// reads the log, the snapshot and its blobs from the rehearsal and the artifact directory and decodes them with the shared module's own packages, the ones the
// node applies them with.
func (r *RealRig) restartAndRead(ctx context.Context) (map[string]int, error) {
	out, err := r.restartLog(ctx)
	if err != nil {
		return out, err
	}
	files, wipe, err := r.Host.RehearsalKeyFiles(ctx, "")
	if err != nil {
		return out, err
	}
	defer wipe()
	keys := map[string][]byte{}
	for d, b := range files {
		keys["kek_"+d] = b
	}
	if err := r.Host.RehearsalRun(ctx, "worker", keys); err != nil {
		return out, err
	}
	rd, err := r.readLog(ctx, r.floor)
	for k, v := range rd {
		out[k] = v
	}
	return out, err
}

// readLog decodes what the one-off compiler wrote: every entry of config_log must chain by wire.EntryHash and pass wire.ValidateEntry, the newest snapshot
// must decode, name the entry hash of its seq, and every profile blob it lists must open with blob.Open. The head's signature is the hub's act when it serves
// the head (it is not in the database), so the host checks the chain that the signature covers.
//
// It also holds the log to the three things 9.8 says the restart writes: the first entry has 32 zero bytes as its previous hash, its sequence is above the head
// floor of the restart, and a log that has entries has a snapshot (a node that sees a head above its own starts from that snapshot).
func (r *RealRig) readLog(ctx context.Context, floor uint64) (map[string]int, error) {
	facts := map[string]int{}
	out, err := r.Host.ScratchRun(ctx, sqlReadLog)
	if err != nil {
		return facts, err
	}
	var prev [32]byte
	var prevSet bool
	hashes := map[uint64]string{}
	var snap []string
	flag := ""
	for _, ln := range strings.Split(out, "\n") {
		ln = strings.TrimSpace(ln)
		switch {
		case strings.HasPrefix(ln, "e|"):
			f := strings.Split(ln, "|")
			if len(f) != 5 {
				return facts, errors.New("a log row did not read")
			}
			seq, _ := strconv.ParseUint(f[1], 10, 64)
			payload, perr := hex.DecodeString(f[4])
			want, herr := hex.DecodeString(f[3])
			if perr != nil || herr != nil || len(want) != 32 {
				return facts, errors.New("a log row did not read")
			}
			var e policyv1.ConfigEntry
			if err := proto.Unmarshal(payload, &e); err != nil || e.Seq != seq {
				return facts, fmt.Errorf("the entry %d does not decode", seq)
			}
			if err := wire.ValidateEntry(&e); err != nil {
				return facts, fmt.Errorf("the entry %d is refused by the wire validator", seq)
			}
			if prevSet && string(e.PrevHash) != string(prev[:]) {
				return facts, fmt.Errorf("the entry %d does not chain to the one before it", seq)
			}
			if !prevSet {
				// A restart starts a new log: its first entry has no predecessor, whatever the old log ended with (9.8).
				if string(e.PrevHash) != string(prev[:]) {
					return facts, fmt.Errorf("the first entry %d does not start from 32 zero bytes", seq)
				}
				if seq <= floor {
					return facts, fmt.Errorf("the first entry %d is not above the head floor %d", seq, floor)
				}
			}
			got := wire.EntryHash(prev, payload)
			if string(got[:]) != string(want) {
				return facts, fmt.Errorf("the entry %d has a hash that the chain does not give", seq)
			}
			prev, prevSet = got, true
			hashes[seq] = f[3]
			facts["entries"]++
		case strings.HasPrefix(ln, "s|"):
			snap = strings.Split(ln, "|")
		case strings.HasPrefix(ln, "r|"):
			flag = strings.TrimPrefix(ln, "r|")
		}
	}
	if facts["entries"] == 0 {
		return facts, errors.New("the restart wrote no entry")
	}
	if flag == "true" || flag == "t" {
		return facts, errors.New("the restart flag is still set after the one-off")
	}
	if len(snap) != 4 {
		// The restart writes its entries and its one snapshot in one transaction, so entries with no snapshot row are a restart that was cut or a script that
		// changed; the node that sees a head above its own would have nothing to start from.
		return facts, errors.New("the restart wrote entries and no snapshot")
	}
	return facts, r.readSnapshot(snap, hashes, facts)
}

func (r *RealRig) readSnapshot(snap []string, hashes map[uint64]string, facts map[string]int) error {
	seq, _ := strconv.ParseUint(snap[1], 10, 64)
	ref, err := hex.DecodeString(snap[3])
	if err != nil || len(ref) != 32 {
		return errors.New("the snapshot's reference did not read")
	}
	data, err := readArtifact(r.artifactsDir(), ref)
	if err != nil {
		return err
	}
	var s signv1.Snapshot
	if err := proto.Unmarshal(data, &s); err != nil || s.Seq != seq || hex.EncodeToString(s.EntryHash) != snap[2] {
		return errors.New("the snapshot does not decode or does not name its entry")
	}
	// The restart deletes the old log and writes a new one, so the newest snapshot's entry is always in it; one that is not is a snapshot of nothing (R3-3).
	if h, ok := hashes[seq]; !ok || h != snap[2] {
		return errors.New("the snapshot's entry is not in the log, or its hash is not the log's")
	}
	facts["snapshot_blobs"] = len(s.Blobs)
	for _, e := range s.Endpoints {
		if err := wire.ValidateEndpoint(e); err != nil {
			return errors.New("an endpoint record of the snapshot is refused by the wire validator")
		}
	}
	for _, b := range s.Blobs {
		if b.Kind != policyv1.BlobKind_BLOB_KIND_PROFILE {
			continue
		}
		bd, err := readArtifact(r.artifactsDir(), b.Hash)
		if err != nil {
			return err
		}
		p, err := blob.Open(bd)
		if err != nil || p == nil {
			return errors.New("a profile blob of the snapshot does not open")
		}
		facts["blobs_opened"]++
	}
	return nil
}

func (r *RealRig) artifactsDir() string {
	if r.ArtifactsDir != "" {
		return r.ArtifactsDir
	}
	return restore.DefaultRehearsalArtifacts
}

// readArtifact reads the file that a hash names and checks the bytes against it, as the artifact store does. The hash must be 32 bytes, so no path can be named.
func readArtifact(dir string, hash []byte) ([]byte, error) {
	if len(hash) != 32 {
		return nil, errors.New("an artifact hash is not 32 bytes")
	}
	// The directory is the compiler one-off's: it is read as root through an os.Root, with no link followed, a regular file only and a size bound (C1R-SEC-r3-3).
	b, err := restore.ReadUntrusted(dir, hex.EncodeToString(hash), blob.MaxSize)
	if err != nil {
		return nil, errors.New("an artifact the snapshot names is not in the store")
	}
	if sum := sha256.Sum256(b); string(sum[:]) != string(hash) {
		return nil, errors.New("an artifact does not match its name")
	}
	return b, nil
}

func parseIDs(in []string) ([]uuid.UUID, error) {
	out := make([]uuid.UUID, len(in))
	for i, s := range in {
		id, err := uuid.Parse(s)
		if err != nil {
			return nil, errors.New("a sealed value's row did not read")
		}
		out[i] = id
	}
	return out, nil
}

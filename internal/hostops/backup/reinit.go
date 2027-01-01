package backup

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/mounts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// Starting a repository again (p7-admin-ops 9.4, `backup init --new`). A server that was broken into holds the catalog key, so the chain it signs
// cannot be trusted past the line the owner held before that, and `rotate backup-sign` cannot help: the old key signs the line that names the new one.
// The repository is moved aside, where its objects only age, and a new one starts under a new key, carrying the `restore` values of the old chain (9.7:
// the audit rows of past restores are judged against them) and followed by a base.
//
// The order is what makes a killed run safe. Everything is judged first and nothing is changed. Then the new repository is built beside the old one,
// complete with its lines, and only then are the two swapped and the key with them, under the catalog lock. reinit.json in the ops directory names what
// is left; while it says the swap is not over, every catalog writer of this host refuses, so no line can be signed by the old key into the new
// repository, or by the new key into the old one, and no first line can be written into an empty directory by the minute timer.

// ErrReinitOpen is what a catalog writer answers while a `backup init --new` is unfinished.
var ErrReinitOpen = errors.New("backup: `backup init --new` did not finish on this server; run it again")

// reinitGap is the gap line that opens the new chain: there is no recovery window until the base that follows, and the line is what makes the
// minute run ask for that base again if it fails (baseOwed).
const reinitGap = "new_chain"

const (
	reinitBuild = "build" // judged and saved; the new repository is not yet built
	reinitSwap  = "swap"  // the new repository is whole beside the old one
	reinitBase  = "base"  // swapped; only the base and the secrets set are left, and writers are open again
)

// reinitState is reinit.json. It holds public values only: numbers, times and the public half of the new key.
type reinitState struct {
	Phase    string                `json:"phase"`
	NoChain  bool                  `json:"no_chain,omitempty"`
	Retired  string                `json:"retired,omitempty"` // where the old repository goes; "" when there is none
	SysID    string                `json:"sysid"`
	NewKey   string                `json:"new_key"`
	Restores []catalog.RestoreInfo `json:"restores,omitempty"`
	Rcpt     string                `json:"rcpt,omitempty"` // hash of the recipients.txt that was judged
}

// ReinitRequest is what `backup init --new` asks.
type ReinitRequest struct {
	NoChain    bool
	VerifyKeys []ed25519.PublicKey // the owner's verify.pub; not with NoChain
	Last       *catalog.Anchor
	From       string // --repo DIR: the old chain is read there; "" is the server's own repository
	// Group answers the group of the pull account, which the new repository is shared with, and makes the account only where the server has
	// none. A run that is refused does not call it: it may change the host. Nil leaves the group alone.
	Group func(context.Context) (int, error)
	// Confirm shows the fingerprint of the recipients and the values read from the database, and returns nil only after the typed yes. Needed with
	// NoChain.
	Confirm func(recipients string, restores []catalog.RestoreInfo) error
	// ConfirmRecipients is asked when recipients.txt on this server is not what every trusted line of the old chain was encrypted to. was are the
	// fingerprints those lines name, the newest last; now is this server's. It returns nil only after the typed yes; a nil func refuses.
	ConfirmRecipients func(was []string, now string) error
}

// ReinitResult is what the command prints.
type ReinitResult struct {
	Resumed   bool
	Retired   string
	VerifyPub string
	Restores  int
	// Recipients is the fingerprint of the recipients.txt the new backups are encrypted to.
	Recipients string
	Base       BaseReport
	// BaseErr and SecretsErr are the failures of the two runs that follow the swap. The new repository stands; the base is asked for again by
	// the next `wal` run and the secrets set by its next tick.
	BaseErr    error
	SecretsErr error
}

func (p Paths) signKeyNew() string       { return filepath.Join(p.Conf, "sign.key.new") }
func (p Paths) reinitPath() string       { return filepath.Join(p.Ops, "reinit.json") }
func (p Paths) reinitStaging() string    { return filepath.Clean(p.Repo) + ".new" }
func (p Paths) walOnMarker() string      { return filepath.Join(p.WALArchive, ".on") }
func (p Paths) retiredName(n int) string { return filepath.Clean(p.Repo) + "." + strconv.Itoa(n) }

func (e *Env) loadReinit() (reinitState, bool, error) {
	var st reinitState
	b, err := readSmall(e.Paths.reinitPath(), 4<<20)
	if errors.Is(err, os.ErrNotExist) {
		return st, false, nil
	}
	if err != nil {
		return st, false, err
	}
	if err := json.Unmarshal(b, &st); err != nil || (st.Phase != reinitBuild && st.Phase != reinitSwap && st.Phase != reinitBase) {
		return st, false, errors.New("backup: reinit.json does not read; a `backup init --new` was cut while it wrote its plan")
	}
	return st, true, nil
}

func (e *Env) saveReinit(st reinitState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := writeFileAtomic(e.Paths.reinitPath(), append(b, '\n'), 0o600); err != nil {
		return err
	}
	syncDir(e.Paths.Ops)
	return nil
}

// ReinitOpen reports a `backup init --new` whose swap is not over. A file that does not read counts as open: the writers stay shut until someone
// has looked.
func (e *Env) ReinitOpen() bool {
	st, found, err := e.loadReinit()
	if err != nil {
		return true
	}
	return found && st.Phase != reinitBase
}

// Reinit is `ctrlz backup init --new`. The caller holds the host lock. It is run again after any stop: it then goes on with the values the first
// run saved, whatever this call asks.
func (e *Env) Reinit(ctx context.Context, req ReinitRequest) (ReinitResult, error) {
	var res ReinitResult
	st, found, err := e.loadReinit()
	if err != nil {
		return res, err
	}
	if found && st.Phase == reinitBase {
		// A base that the minute or the nightly run took since finished the earlier run; this call is a new one.
		has, err := e.hasBase()
		if err != nil {
			return res, err
		}
		if has {
			if err := os.Remove(e.Paths.reinitPath()); err != nil {
				return res, err
			}
			found = false
		}
	}
	res.Resumed = found
	rc, err := e.loadRecipients()
	if err != nil {
		return res, fmt.Errorf("%w (`backup init` or `backup recipients FILE` places recipients.txt)", err)
	}
	// The lock of a `wal` run, held until the swap is over: a run that is archiving finishes first, and the minute timer leaves the queue
	// alone meanwhile.
	wait := *e
	wait.SkipIfBusy = false
	release, _, err := wait.lockWAL(ctx)
	if err != nil {
		return res, err
	}
	released := false
	defer func() {
		if !released {
			release()
		}
	}()
	if !found {
		if st, err = e.planReinit(ctx, req, rc); err != nil {
			return res, err
		}
	} else if st.Rcpt != "" && st.Rcpt != rc.Hash {
		// The recipients are read again by every run, and the file changed since the run that was stopped judged it.
		if err := confirmRecipients(req, []string{st.Rcpt}, rc.Hash); err != nil {
			return res, err
		}
		st.Rcpt = rc.Hash
		if err := e.saveReinit(st); err != nil {
			return res, err
		}
	}
	res.Retired, res.Restores, res.Recipients = st.Retired, len(st.Restores), seal.Fingerprint(rc.Hash)
	if st.Phase == reinitBuild {
		gid, err := pullGroupOf(ctx, req)
		if err != nil {
			return res, err
		}
		if err := e.buildNewRepo(ctx, &st, rc, gid); err != nil {
			return res, err
		}
		st.Phase = reinitSwap
		if err := e.saveReinit(st); err != nil {
			return res, err
		}
	}
	if st.Phase == reinitSwap {
		if err := e.swapRepo(ctx, st); err != nil {
			return res, err
		}
		st.Phase = reinitBase
		if err := e.saveReinit(st); err != nil {
			return res, err
		}
	}
	release()
	released = true
	signer, err := e.loadSigner()
	if err != nil {
		return res, err
	}
	res.VerifyPub = signer.PublicText() + "\n"
	res.Base, res.BaseErr = e.BaseRecorded(ctx)
	if e.Paths.SecretsDir != "" {
		res.SecretsErr = e.secretsStep(ctx)
	}
	if res.BaseErr == nil {
		if err := os.Remove(e.Paths.reinitPath()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return res, err
		}
	}
	return res, nil
}

// planReinit judges everything, asks what has to be asked and only then writes the audit note and saves the plan. Until the plan is saved nothing
// on the disk has changed but sign.key.new, which no line names.
func (e *Env) planReinit(ctx context.Context, req ReinitRequest, rc *seal.Recipients) (reinitState, error) {
	st := reinitState{Phase: reinitBuild, NoChain: req.NoChain, Rcpt: rc.Hash}
	if req.NoChain && req.Confirm == nil {
		return st, errors.New("backup: --no-chain needs the typed yes")
	}
	sys, err := oneValue(e.PG.Query(ctx, "SELECT system_identifier FROM pg_control_system()"))
	if err != nil || !catalogSysIDOK(sys) {
		return st, errors.New("backup: the database did not say which system it is; nothing changed")
	}
	st.SysID = sys
	var was []string // what the trusted lines of the old chain were encrypted to, the newest last
	if req.NoChain {
		if st.Restores, err = e.auditRestores(ctx); err != nil {
			return st, err
		}
	} else if st.Restores, was, err = e.chainRestores(ctx, req, sys); err != nil {
		return st, err
	}
	if err := e.checkTimeline(ctx, st.Restores, req.NoChain); err != nil {
		return st, err
	}
	if st.Retired, err = e.retireName(); err != nil {
		return st, err
	}
	// The questions come after every refusal, so that nobody answers for a run that was never going to happen.
	if req.NoChain {
		if err := req.Confirm(seal.Fingerprint(rc.Hash), st.Restores); err != nil {
			return st, err
		}
	} else if slices.ContainsFunc(was, func(h string) bool { return h != rc.Hash }) {
		// A thief of this server can write recipients.txt. The lines written before that say who could open the backups then, and the new chain
		// must not leave that without a word. Every trusted line counts and not the newest alone: without --last, on a server that was broken
		// into and kept running, the newest lines already name the thief's file. An owner who changed the recipients is asked as well.
		if err := confirmRecipients(req, was, rc.Hash); err != nil {
			return st, err
		}
	}
	// Before anything is written, so that a server whose account cannot be had is told while nothing has changed and the backups still run.
	if _, err := pullGroupOf(ctx, req); err != nil {
		return st, err
	}
	// The chained log before the first change on the disk, and nothing changes when it cannot be written, as for `rotate backup-sign`. It comes
	// after the refusals and the questions, so a run that did nothing leaves no row that says the key was being replaced. A run that goes on after
	// a stop does not write it again: it must finish with the database down, since a restore is refused until it has.
	if e.Note != nil {
		if err := e.Note(ctx, "key.backup_rotated", nil); err != nil {
			return st, errors.New("backup: the audit note was not written, so nothing changed (is the admin container up?)")
		}
	}
	for _, d := range []string{e.Paths.Ops, e.Paths.Conf} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return st, err
		}
	}
	key, err := catalog.GenerateKey(randReader{})
	if err != nil {
		return st, err
	}
	// One that an earlier run left before it saved its plan is not named anywhere.
	if err := os.Remove(e.Paths.signKeyNew()); err != nil && !errors.Is(err, os.ErrNotExist) {
		return st, err
	}
	if err := writeNew(e.Paths.signKeyNew(), key.Text(), 0o600); err != nil {
		return st, err
	}
	st.NewKey = key.PublicBase64()
	return st, e.saveReinit(st)
}

func pullGroupOf(ctx context.Context, req ReinitRequest) (int, error) {
	if req.Group == nil {
		return -1, nil
	}
	gid, err := req.Group(ctx)
	if err != nil {
		return -1, fmt.Errorf("backup: the group of the pull account: %w", err)
	}
	return gid, nil
}

func confirmRecipients(req ReinitRequest, was []string, now string) error {
	prints := make([]string, len(was))
	for i, h := range was {
		prints[i] = seal.Fingerprint(h)
	}
	if req.ConfirmRecipients == nil {
		return fmt.Errorf("backup: not all of the old backups were encrypted to the recipients.txt of this server (%s): they name %s. Nothing changed. Put yours back with `ctrlz backup recipients FILE`", seal.Fingerprint(now), strings.Join(prints, ", "))
	}
	return req.ConfirmRecipients(prints, seal.Fingerprint(now))
}

// retireName is where the repository goes, "" when there is none. It refuses what cannot be moved, before anything is written.
func (e *Env) retireName() (string, error) {
	repo := filepath.Clean(e.Paths.Repo)
	info, err := os.Lstat(repo)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	case !info.IsDir():
		// Renaming a link would move the link and leave the old data where the new repository is not.
		return "", fmt.Errorf("backup: %s is not a directory; put the repository itself there before this command moves it", repo)
	}
	// A disk mounted at the repository cannot be renamed, and the swap would fail after its plan was saved, with every backup stopped.
	at, err := mounts.Point(e.Mounts, repo)
	if err != nil {
		return "", fmt.Errorf("backup: %w, so nothing changed", err)
	}
	if at != "" {
		return "", fmt.Errorf("backup: %s is a mount point, so the repository cannot be moved aside, and nothing changed. Mount that disk one level up, at %s, keep the repository in the directory %s inside it, and run this again (the Backups page has the commands)", at, filepath.Dir(repo), filepath.Base(repo))
	}
	for n := 1; n < 1000; n++ {
		if _, err := os.Lstat(e.Paths.retiredName(n)); errors.Is(err, os.ErrNotExist) {
			return e.Paths.retiredName(n), nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("backup: too many earlier repositories beside this one")
}

// oneValue is the answer of a statement that selects one column of one row. The statement stays written at its call, where the SQL lint
// reads it.
func oneValue(rows [][]string, err error) (string, error) {
	if err != nil {
		return "", err
	}
	if len(rows) != 1 || len(rows[0]) != 1 {
		return "", errors.New("backup: the database answered an unexpected shape")
	}
	return rows[0][0], nil
}

// chainRestores verifies the old chain under the owner's keys and takes its restore values, and the recipients its lines name, each once, in the
// order of their newest line. Nothing after --last is read.
func (e *Env) chainRestores(ctx context.Context, req ReinitRequest, sys string) ([]catalog.RestoreInfo, []string, error) {
	dir := req.From
	if dir == "" {
		dir = e.Paths.Repo
	}
	files, err := catalog.ReadFiles(dir)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: the old catalog in %s does not read (%w); where no chain is left, use --no-chain", dir, err)
	}
	chain, err := catalog.Verify(files, req.VerifyKeys, req.Last)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: the old chain in %s does not verify: %w", dir, err)
	}
	if last, _, ok := chain.Last(); !ok || last.SysID != sys {
		return nil, nil, fmt.Errorf("backup: the old chain is of another PostgreSQL system than this database: %w", catalog.ErrOtherSystem)
	}
	out := distinctRestores(chain.Lines)
	// The database is the second witness: every system.restore row must have a line, or the new chain would leave a row nothing vouches for.
	// The case that loses one is a restore made after the --last line, or a --repo copy older than the restore.
	if e.Audit == nil {
		return nil, nil, errors.New("backup: no audit check is wired")
	}
	lines := make([]catalog.Line, len(out))
	for i := range out {
		lines[i] = catalog.Line{Kind: catalog.KindRestore, Restore: &out[i]}
	}
	ok, err := e.Audit.Verify(ctx, bytes.NewReader(AuditExport(lines)))
	if err != nil {
		return nil, nil, fmt.Errorf("backup: audit-verify did not run, so nothing changed: %w", err)
	}
	if !ok {
		return nil, nil, errors.New("backup: the audit log holds a restore that the old chain has no line for, or its chain is broken (audit-verify). On a server that `restore full` rebuilt, leave --repo and --last out: its own repository holds the restore line")
	}
	var rcpts []string
	// A key line names no recipients, and neither does the line a restore wrote.
	for _, l := range chain.Lines {
		if l.Rcpt == "" {
			continue
		}
		if i := slices.Index(rcpts, l.Rcpt); i >= 0 {
			rcpts = slices.Delete(rcpts, i, i+1)
		}
		rcpts = append(rcpts, l.Rcpt)
	}
	return out, rcpts, nil
}

// distinctRestores are the restore values of a chain, oldest first, one per restore: a monthly file carries copies (9.4). Each is returned as a
// first writing (Of 0), since the numbers of the old chain mean nothing in the new one and one of them could meet a new line's.
func distinctRestores(lines []catalog.Line) []catalog.RestoreInfo {
	type at struct {
		origin int64
		info   catalog.RestoreInfo
	}
	seen := map[int64]bool{}
	var found []at
	for _, l := range lines {
		if l.Kind != catalog.KindRestore || l.Restore == nil {
			continue
		}
		o := l.Restore.Origin(l.N)
		if seen[o] {
			continue
		}
		seen[o] = true
		r := *l.Restore
		r.Of = 0
		found = append(found, at{o, r})
	}
	sort.Slice(found, func(i, j int) bool { return found[i].origin < found[j].origin })
	var out []catalog.RestoreInfo
	for _, f := range found {
		out = append(out, f.info)
	}
	return out
}

// auditRestoreRow is the params of a system.restore row (audit.SystemRestore). The names are repeated here because the host tool does not link
// the audit package; a test holds the two together.
type auditRestoreRow struct {
	To             int64  `json:"to"`
	StaleFacts     string `json:"stale_facts"`
	ClosingOnly    string `json:"closing_only"`
	Undelete       string `json:"undelete"`
	ClickHouse     bool   `json:"clickhouse"`
	Timeline       int    `json:"timeline"`
	Parent         int    `json:"parent"`
	ForkLSNHi      int64  `json:"fork_lsn_hi"`
	ForkLSNLo      int64  `json:"fork_lsn_lo"`
	StoppedAt      int64  `json:"stopped_at"`
	PromotedAt     int64  `json:"promoted_at"`
	HeadID         int64  `json:"head_id"`
	Secrets        bool   `json:"secrets"`
	SkipClickHouse bool   `json:"skip_clickhouse"`
}

// info is the restore value a line holds for this row. The row keeps only a print of the cut head's hash, so the line names no cut: that field
// is read by the head step alone, to sign the next head of the same chain, and a new chain has no earlier head.
func (r auditRestoreRow) info() catalog.RestoreInfo {
	stamp := func(u int64) string { return time.Unix(u, 0).UTC().Format(catalog.TimeLayout) }
	out := catalog.RestoreInfo{
		Timeline: r.Timeline, Parent: r.Parent, ForkLSN: fmt.Sprintf("%X/%X", uint32(r.ForkLSNHi), uint32(r.ForkLSNLo)),
		StoppedAt: stamp(r.StoppedAt), PromotedAt: stamp(r.PromotedAt), HeadID: r.HeadID,
	}
	if r.To != 0 {
		out.To = stamp(r.To)
	}
	reason := func(name, v string) {
		if v != "" && v != "none" {
			out.Flags = append(out.Flags, name)
		}
	}
	reason("stale-facts", r.StaleFacts)
	reason("closing-only", r.ClosingOnly)
	reason("undelete", r.Undelete)
	for _, f := range []struct {
		name string
		on   bool
	}{{"clickhouse", r.ClickHouse}, {"secrets", r.Secrets}, {"skip-clickhouse", r.SkipClickHouse}} {
		if f.on {
			out.Flags = append(out.Flags, f.name)
		}
	}
	return out
}

// auditRestores reads the system.restore rows of the database, oldest first (--no-chain: the only account of the restores that is left).
func (e *Env) auditRestores(ctx context.Context) ([]catalog.RestoreInfo, error) {
	// jsonb renders on one line, and the values of this action are numbers and closed words, so no row holds the separator of the script.
	rows, err := e.PG.Query(ctx, "SELECT params::text FROM ctrlz.audit_log WHERE action = 'system.restore' ORDER BY id")
	if err != nil {
		return nil, fmt.Errorf("backup: the system.restore rows do not read, so nothing changed: %w", err)
	}
	var out []catalog.RestoreInfo
	for i, row := range rows {
		var r auditRestoreRow
		if len(row) != 1 || json.Unmarshal([]byte(row[0]), &r) != nil || r.Timeline < 1 || r.Parent < 1 || r.StoppedAt <= 0 || r.PromotedAt <= 0 || r.HeadID < 0 {
			return nil, fmt.Errorf("backup: system.restore row %d does not read; nothing changed", i+1)
		}
		out = append(out, r.info())
	}
	return out, nil
}

// checkTimeline holds the values to the database: a restore picks the timeline of the newest restore line (9.6 step 1), so a line that is
// missing would make every restore from the new repository look for WAL on a timeline the server has left.
func (e *Env) checkTimeline(ctx context.Context, restores []catalog.RestoreInfo, noChain bool) error {
	v, err := oneValue(e.PG.Query(ctx, "SELECT timeline_id FROM pg_control_checkpoint()"))
	if err != nil {
		return fmt.Errorf("backup: the timeline of the database does not read, so nothing changed: %w", err)
	}
	now, err := strconv.Atoi(v)
	if err != nil || now < 1 {
		return errors.New("backup: the database answered no timeline")
	}
	want := 1
	if len(restores) > 0 {
		want = restores[len(restores)-1].Timeline
	}
	// Without a restore line the first timeline that has a base is taken, so a database on a later one and no lines still restores.
	if now == want || (noChain && len(restores) == 0) {
		return nil
	}
	return fmt.Errorf("backup: the database is on timeline %d, and the newest restore that was found leads to timeline %d, so a restore line is missing. Nothing changed. On a server that `restore full` rebuilt, leave --repo and --last out", now, want)
}

// buildNewRepo writes the new repository beside the live one: the directories, the restore values and the gap line, signed by the new key.
// A run that was stopped here left a directory that nothing reads, which is made again.
func (e *Env) buildNewRepo(ctx context.Context, st *reinitState, rc *seal.Recipients, gid int) error {
	signer, err := e.newSigner(st.NewKey)
	if err != nil {
		return err
	}
	dir := e.Paths.reinitStaging()
	if err := os.RemoveAll(dir); err != nil {
		return err
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return err
	}
	for _, d := range []string{"", "base", "wal", "clickhouse", "secrets"} {
		p := filepath.Join(dir, d)
		if err := os.MkdirAll(p, 0o750); err != nil {
			return err
		}
		if err := os.Chmod(p, 0o750); err != nil {
			return err
		}
	}
	// Before the lines, so that the monthly file takes the group of the directory.
	if gid >= 0 {
		if err := ShareRepo(dir, gid); err != nil {
			return err
		}
	}
	w := &catalog.Writer{Dir: dir, Signer: signer, Lock: e.Lock, Now: e.Now, SyncFile: e.syncFile, WriteFile: e.writeFile}
	if err := w.Update(ctx, func(tx *catalog.Tx) error {
		for i := range st.Restores {
			r := st.Restores[i]
			if _, err := tx.Append(catalog.Line{Kind: catalog.KindRestore, SysID: st.SysID, Rcpt: rc.Hash, Restore: &r}); err != nil {
				return err
			}
		}
		_, err := tx.Append(catalog.Line{Kind: catalog.KindGap, Reason: reinitGap, SysID: st.SysID, Rcpt: rc.Hash})
		return err
	}); err != nil {
		return err
	}
	syncDir(dir)
	syncDir(parent)
	return nil
}

// newSigner is the key of the plan: sign.key.new, or sign.key once the swap has renamed it.
func (e *Env) newSigner(pub string) (*catalog.Signer, error) {
	for _, p := range []string{e.Paths.signKeyNew(), e.Paths.signKey()} {
		b, err := readSmall(p, 4096)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if s, err := catalog.ParseSigner(b); err == nil && s.PublicBase64() == pub {
			return s, nil
		}
	}
	return nil, errors.New("backup: the new key that reinit.json names is not on this server; remove reinit.json and sign.key.new, then run `backup init --new` again")
}

// swapRepo puts the new repository and its key in place. It holds the catalog lock throughout, so no writer that was already waiting for it can
// sign a line between the two halves. Every step looks at the disk first, so a run stopped at any point is finished by the next.
func (e *Env) swapRepo(ctx context.Context, st reinitState) error {
	unlock, err := e.Lock.Lock(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	repo, staging := filepath.Clean(e.Paths.Repo), e.Paths.reinitStaging()
	exists := func(p string) (bool, error) {
		_, err := os.Lstat(p)
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return err == nil, err
	}
	built, err := exists(staging)
	if err != nil {
		return err
	}
	if built {
		if st.Retired != "" {
			moved, err := exists(st.Retired)
			if err != nil {
				return err
			}
			if !moved {
				if err := MarkSetAside(repo, e.Now()); err != nil {
					return fmt.Errorf("backup: the move of the old repository could not be recorded in it: %w", err)
				}
				if err := os.Rename(repo, st.Retired); err != nil {
					// Nothing has moved yet, so giving up is safe, and the writers stay shut until the plan is gone.
					return fmt.Errorf("backup: the old repository could not be moved to %s: %w. To give up instead, remove %s, %s and %s: the old repository is as it was",
						st.Retired, err, e.Paths.reinitPath(), e.Paths.signKeyNew(), staging)
				}
			}
		}
		// Only an empty directory goes: something else that made one at the path has put nothing in it, or a person has to look.
		if err := os.Remove(repo); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("backup: %s holds files that this run did not put there; move them away and run it again", repo)
		}
		if err := os.Rename(staging, repo); err != nil {
			return err
		}
	}
	if ok, err := exists(repo); err != nil || !ok {
		return errors.Join(err, errors.New("backup: the new repository is not there; remove reinit.json and run `backup init --new` again"))
	}
	syncDir(filepath.Dir(repo))
	pending, err := exists(e.Paths.signKeyNew())
	if err != nil {
		return err
	}
	if pending {
		// A rotation that the old key had begun ends with the old chain.
		if err := os.Remove(e.Paths.signKeyNext()); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if err := os.Rename(e.Paths.signKeyNew(), e.Paths.signKey()); err != nil {
			return err
		}
	}
	signer, err := e.loadSigner()
	if err != nil {
		return err
	}
	if signer.PublicBase64() != st.NewKey {
		return errors.New("backup: sign.key is not the key that reinit.json names")
	}
	// The new half alone: the old one is in a thief's hands, and this host must not go on trusting it.
	if err := writeFileAtomic(e.Paths.VerifyPubFile(), []byte(signer.PublicText()+"\n"), 0o644); err != nil {
		return err
	}
	syncDir(e.Paths.Conf)
	// What the old chain was judged by, and the pacing of the runs: the new one starts with none of it.
	for _, n := range []string{"checks.json", "base.tried", "head.at", "secrets.hash"} {
		if err := os.Remove(filepath.Join(e.Paths.Ops, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	// Archiving has to be on before the base: without the marker archive.sh drops the segments the base's window needs, and the first `wal`
	// run would open another gap and ask for a second base.
	if e.Paths.WALArchive != "" {
		f, err := os.OpenFile(e.Paths.walOnMarker(), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
		switch {
		case err == nil:
			return f.Close()
		case errors.Is(err, fs.ErrExist), errors.Is(err, os.ErrNotExist):
		default:
			return err
		}
	}
	return nil
}

// SignsOtherThan reports a server whose signing key is not the one that signed the end of a chain. A restore from --repo copies that chain into this
// server's repository and signs its own lines with this server's key, so under another key the result verifies under neither: the case after
// `backup init --new` with the moved repository as --repo, or with a copy older than a rotation. A server with no key yet (a rebuilt one, which takes
// it from the secrets set of that same chain) is not one of them, and a rotation that is half done counts by either half.
func (e *Env) SignsOtherThan(chain ed25519.PublicKey) (bool, error) {
	found := false
	for _, p := range []string{e.Paths.signKey(), e.Paths.signKeyNext()} {
		b, err := readSmall(p, 4096)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			return false, err
		}
		s, err := catalog.ParseSigner(b)
		if err != nil {
			if p == e.Paths.signKey() {
				return false, err
			}
			continue // a torn sign.key.next that no line names (rotatesign.go)
		}
		if s.Public().Equal(chain) {
			return false, nil
		}
		found = true
	}
	return found, nil
}

// hasBase reports a base line in the server's own catalog.
func (e *Env) hasBase() (bool, error) {
	lines, err := e.recentLines()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || errors.Is(err, io.EOF) {
			return false, nil
		}
		return false, err
	}
	for _, l := range lines {
		if l.Kind == catalog.KindBase {
			return true, nil
		}
	}
	return false, nil
}

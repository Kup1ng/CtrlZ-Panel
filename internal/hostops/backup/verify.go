package backup

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// VerifyReport is what `ctrlz backup verify` found. Problems hold names and numbers only.
type VerifyReport struct {
	Lines    int
	Objects  int // object lines whose file is in the repository
	Aged     int // object lines whose file is gone: aged out, not a fault (9.4)
	Rehashed int
	// AfterAnchor counts the objects in the tree that only a line after --last names: never read, and not a problem (C1R-SEC-r1-1).
	AfterAnchor int
	Problems    []string
	Chain       *catalog.Chain
}

// OK is true when nothing was found.
func (r VerifyReport) OK() bool { return len(r.Problems) == 0 }

const noLineProblem = "an object has no line: "

// ErrCatalogChanged is a catalog that no longer holds the line that Verify read first, when it reads it again.
var ErrCatalogChanged = errors.New("backup: the catalog changed under verify and does not continue the chain that was read first")

// Forgive drops the problem "no line" of one object. A resumed restore uses it for the history file of its own new timeline: a kill between
// that object and its line leaves exactly this, and the step the resume runs again replaces the object and writes the line.
func (r *VerifyReport) Forgive(object string) {
	kept := r.Problems[:0]
	for _, p := range r.Problems {
		if p != noLineProblem+object {
			kept = append(kept, p)
		}
	}
	r.Problems = kept
}

// Verify checks the chain against verify.pub, re-hashes the objects whose line number falls on today's seventh (all of them when
// all is set, as a restore does for the ones it needs), and finds objects with no line and names that are not ours: nothing is
// trusted because it opens (9.4). It holds no lock while it hashes, which can take longer than the minute between two `wal` runs.
func (e *Env) Verify(ctx context.Context, keys []ed25519.PublicKey, last *catalog.Anchor, all bool) (VerifyReport, error) {
	var rep VerifyReport
	chain, err := e.readChain(keys, last)
	if err != nil {
		return rep, err
	}
	rep.Chain, rep.Lines = chain, len(chain.Lines)
	if e.AfterCatalogRead != nil {
		e.AfterCatalogRead()
	}
	known := objectLines(chain)
	day := e.Now().UTC().YearDay()
	for _, l := range chain.Lines {
		if !l.Kind.HasObject() {
			continue
		}
		if err := e.checkObject(&rep, l, all || int(l.N%7) == day%7); err != nil {
			return rep, err
		}
	}
	var unlisted []string
	for _, p := range e.treeObjects() {
		if _, ok := known[p]; !ok {
			if chain.IgnoredObjects[p] {
				rep.AfterAnchor++
				continue
			}
			unlisted = append(unlisted, p)
		}
	}
	if len(unlisted) > 0 {
		if err := e.judgeUnlisted(ctx, &rep, keys, last, unlisted, all, day); err != nil {
			return rep, err
		}
	}
	sort.Strings(rep.Problems)
	return rep, ctx.Err()
}

// judgeUnlisted judges the files that the first read of the catalog does not name. Verify runs beside the minute `wal` run, which archives
// a segment a minute (and beside a base or a ClickHouse run when it is typed), so such a file is only a candidate: its line may be newer
// than that read. Every writer gives an object its name inside the catalog lock and writes the line before it lets go (stagedObject), so a
// second read under that lock holds the line of every file a writer made. What it still does not name is a problem.
func (e *Env) judgeUnlisted(ctx context.Context, rep *VerifyReport, keys []ed25519.PublicKey, last *catalog.Anchor, unlisted []string, all bool, day int) error {
	now, there, err := e.readAgain(ctx, keys, last, unlisted)
	if err != nil {
		return err
	}
	// The second read has to be the same chain, grown: a catalog that was replaced meanwhile must not vouch for a file.
	if !continues(rep.Chain, now) {
		return ErrCatalogChanged
	}
	named := objectLines(now)
	for _, p := range there {
		l, ok := named[p]
		switch {
		case ok:
			if err := e.checkObject(rep, l, all || int(l.N%7) == day%7); err != nil {
				return err
			}
		case now.IgnoredObjects[p]: // named only by a line after --last: as in the first read, never trusted and no problem
			rep.AfterAnchor++
		default:
			rep.Problems = append(rep.Problems, noLineProblem+p)
		}
	}
	return nil
}

// readAgain reads the catalog under its lock and says which of the candidates are still there. Both happen in one critical section, so a
// file that a failed append or a sweep removed meanwhile is not reported, and none can appear without its line. It writes nothing.
func (e *Env) readAgain(ctx context.Context, keys []ed25519.PublicKey, last *catalog.Anchor, candidates []string) (*catalog.Chain, []string, error) {
	if err := os.MkdirAll(e.Paths.Ops, 0o700); err != nil {
		return nil, nil, err
	}
	unlock, err := e.Lock.Lock(ctx)
	switch {
	case errors.Is(err, hostlock.ErrUnsupported):
		unlock = func() {} // only Linux has the lock, and only a Linux server runs the host tool (lockWAL)
	case err != nil:
		return nil, nil, fmt.Errorf("backup: the catalog lock, to read the catalog again: %w", err)
	}
	defer unlock()
	chain, err := e.readChain(keys, last)
	if err != nil {
		return nil, nil, err
	}
	var there []string
	for _, p := range candidates {
		if _, err := os.Lstat(filepath.Join(e.Paths.Repo, filepath.FromSlash(p))); !errors.Is(err, fs.ErrNotExist) {
			there = append(there, p)
		}
	}
	return chain, there, nil
}

func (e *Env) readChain(keys []ed25519.PublicKey, last *catalog.Anchor) (*catalog.Chain, error) {
	files, err := catalog.ReadFiles(e.Paths.Repo)
	if err != nil {
		return nil, err
	}
	return catalog.Verify(files, keys, last)
}

// ReadGrown reads the catalog again under its lock for a run that added lines since it read first: the drain of a restore (9.6 step 3).
// It refuses a chain that is not first, grown, so the second read is trusted no less than the first.
func (e *Env) ReadGrown(ctx context.Context, keys []ed25519.PublicKey, last *catalog.Anchor, first *catalog.Chain) (*catalog.Chain, error) {
	now, _, err := e.readAgain(ctx, keys, last, nil)
	if err != nil {
		return nil, err
	}
	if !continues(first, now) {
		return nil, ErrCatalogChanged
	}
	return now, nil
}

// continues is true when next holds the newest line of first, which by the hashes of the chain means every line before it too. It does not
// compare the oldest lines: retention may have taken an aged-out monthly file between the two reads.
func continues(first, next *catalog.Chain) bool {
	l, hash, ok := first.Last()
	if !ok || len(next.Lines) == 0 {
		return false
	}
	i := l.N - next.Lines[0].N
	return i >= 0 && i < int64(len(next.Lines)) && next.Hashes[i] == hash
}

func objectLines(c *catalog.Chain) map[string]catalog.Line {
	out := map[string]catalog.Line{}
	for _, l := range c.Lines {
		if l.Kind.HasObject() {
			out[catalog.ObjectPath(l)] = l
		}
	}
	return out
}

// checkObject holds the file of one object line against it. A file that is gone has aged out (9.4), also when retention takes it between
// the look and the read.
func (e *Env) checkObject(rep *VerifyReport, l catalog.Line, rehash bool) error {
	path := filepath.Join(e.Paths.Repo, filepath.FromSlash(catalog.ObjectPath(l)))
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		rep.Aged++
		return nil
	}
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || st.Size() != l.Size {
		rep.Objects++
		rep.Problems = append(rep.Problems, fmt.Sprintf("object of line %d: size or type differs", l.N))
		return nil
	}
	if rehash {
		h, err := fileSHA256(path)
		if errors.Is(err, fs.ErrNotExist) {
			rep.Aged++
			return nil
		}
		if err != nil {
			return err
		}
		rep.Rehashed++
		if h != l.SHA256 {
			rep.Problems = append(rep.Problems, fmt.Sprintf("object of line %d: hash differs", l.N))
		}
	}
	rep.Objects++
	return nil
}

// treeObjects lists the files of the object directories below the repository root as slash paths, temporary files excluded.
func (e *Env) treeObjects() []string {
	var out []string
	for _, d := range []string{"base", "clickhouse", "secrets", "wal"} {
		_ = filepath.WalkDir(filepath.Join(e.Paths.Repo, d), func(p string, ent fs.DirEntry, err error) error {
			if err != nil || ent.IsDir() || isTemp(ent.Name()) {
				return nil
			}
			rel, rerr := filepath.Rel(e.Paths.Repo, p)
			if rerr == nil {
				out = append(out, strings.ReplaceAll(rel, string(filepath.Separator), "/"))
			}
			return nil
		})
	}
	return out
}

func fileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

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

// Verify checks the chain against verify.pub, re-hashes the objects whose line number falls on today's seventh (all of them when
// all is set, as a restore does for the ones it needs), and finds objects with no line and names that are not ours: nothing is
// trusted because it opens (9.4).
func (e *Env) Verify(ctx context.Context, keys []ed25519.PublicKey, last *catalog.Anchor, all bool) (VerifyReport, error) {
	var rep VerifyReport
	files, err := catalog.ReadFiles(e.Paths.Repo)
	if err != nil {
		return rep, err
	}
	chain, err := catalog.Verify(files, keys, last)
	if err != nil {
		return rep, err
	}
	rep.Chain, rep.Lines = chain, len(chain.Lines)
	known := map[string]catalog.Line{}
	day := e.Now().UTC().YearDay()
	for _, l := range chain.Lines {
		if !l.Kind.HasObject() {
			continue
		}
		p := catalog.ObjectPath(l)
		known[p] = l
		path := filepath.Join(e.Paths.Repo, filepath.FromSlash(p))
		st, err := os.Lstat(path)
		if errors.Is(err, fs.ErrNotExist) {
			rep.Aged++
			continue
		}
		if err != nil {
			return rep, err
		}
		rep.Objects++
		if !st.Mode().IsRegular() || st.Size() != l.Size {
			rep.Problems = append(rep.Problems, fmt.Sprintf("object of line %d: size or type differs", l.N))
			continue
		}
		if all || int(l.N%7) == day%7 {
			rep.Rehashed++
			h, err := fileSHA256(path)
			if err != nil {
				return rep, err
			}
			if h != l.SHA256 {
				rep.Problems = append(rep.Problems, fmt.Sprintf("object of line %d: hash differs", l.N))
			}
		}
	}
	for _, p := range e.treeObjects() {
		if _, ok := known[p]; !ok {
			if chain.IgnoredObjects[p] {
				rep.AfterAnchor++
				continue
			}
			rep.Problems = append(rep.Problems, "an object has no line: "+p)
		}
	}
	sort.Strings(rep.Problems)
	return rep, ctx.Err()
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

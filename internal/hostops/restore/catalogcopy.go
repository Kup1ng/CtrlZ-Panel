package restore

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// copyMarker says that a copy of the catalog into this repository began and has not ended. It holds the names of the files the copy brings, one
// a line, and it is written before the first file lands and removed after the last. Without it a copy killed between two files would leave a
// repository that has files, which the next run takes for the server's own chain and extends: the chain on the new server would fork from the
// owner's real one (C1R-6). The name does not match a catalog file, so catalog.ListFiles never lists it.
const copyMarker = ".catalog-copy"

// copyCatalog puts the verified catalog files of --repo into the repository of this server when that repository has no catalog file yet, which is
// a new server (p7-admin-ops 9.4, 9.6 step 4). Each file is written under a temporary name and renamed, so a file that has its final name is whole.
// verified are the lines of the chain that the command verified; the bytes that are copied must parse to exactly them.
//
// cut is true when the chain was verified up to a --last anchor. The files of --repo then hold rows after the anchor (that is why the owner gave it:
// they may be forged), and those rows are left out: the last file is cut at the anchor line and later files are not copied, so the chain on the new
// server ends where the owner's does and never carries a thief's line (F2 of the C1R review). dropped counts the rows left out. Without cut, a file
// that holds more rows than verified is a file that changed after the verification and is refused.
//
// A repository that has files and no marker is the server's own chain and is left alone; one that has the marker is a copy that was cut, and
// the run brings the missing files and removes the marker. Only the monthly files move: the objects stay in the directory that --repo names,
// which this run reads and never writes.
func copyCatalog(from, to string, verified []catalog.Line, cut bool) (copied, dropped int, err error) {
	if to == "" || to == from {
		return 0, 0, nil
	}
	if err := os.MkdirAll(to, 0o750); err != nil {
		return 0, 0, err
	}
	root, err := os.OpenRoot(to)
	if err != nil {
		return 0, 0, err
	}
	defer root.Close()
	have, err := catalog.ListFiles(to)
	if err != nil {
		return 0, 0, err
	}
	marker, merr := root.ReadFile(copyMarker)
	resuming := merr == nil
	if merr != nil && !errors.Is(merr, os.ErrNotExist) {
		return 0, 0, merr
	}
	if len(have) > 0 && !resuming {
		return 0, 0, nil // the server's own chain
	}
	names, err := catalog.ListFiles(from)
	if err != nil {
		return 0, 0, err
	}
	if len(names) == 0 {
		return 0, 0, errors.New("the catalog of --repo holds no file")
	}
	data, err := catalog.ReadFiles(from)
	if err != nil {
		return 0, 0, err
	}
	// The files are read here a second time, after the chain was verified from them, and the directory may be one that another process writes (an offline
	// copy on a mounted disk). What is copied is judged against the verified lines, so a file that changed in between never reaches this server's chain
	// (C1R-SEC-r2-4).
	names, data, dropped, err = trimToVerified(names, data, verified, cut)
	if err != nil {
		return 0, 0, err
	}
	list := strings.Join(names, "\n") + "\n"
	if resuming && string(marker) != list {
		return 0, 0, errors.New("a copy of another catalog was cut in this repository; remove its files and the marker by hand")
	}
	if !resuming {
		if err := writeRooted(root, copyMarker, []byte(list), 0o640); err != nil {
			return 0, 0, err
		}
	}
	for i, n := range names {
		base := filepath.Base(n)
		if _, err := root.Lstat(base); err == nil {
			continue // made whole by an earlier run: the name is final only after the rename
		} else if !errors.Is(err, os.ErrNotExist) {
			return copied, dropped, err
		}
		if err := writeRooted(root, base, data[i], 0o640); err != nil {
			return copied, dropped, err
		}
		copied++
	}
	if err := root.Remove(copyMarker); err != nil {
		return copied, dropped, err
	}
	return copied, dropped, nil
}

// trimToVerified says that the rows of the files, in order, are the verified lines, and returns the files to copy. A line is compared by its encoding,
// so a field that the verifier did not read cannot differ unseen. A file that holds only verified rows comes back as the bytes it was read as. With cut,
// rows after the last verified line are not parsed at all (they are not trusted, and may be anything): the file that holds the last verified line is
// rebuilt from its verified rows, and files after it are dropped with their names. Without cut, any row after the last verified line is errCatalogChanged.
func trimToVerified(names []string, files [][]byte, verified []catalog.Line, cut bool) (outNames []string, outFiles [][]byte, dropped int, err error) {
	if len(verified) == 0 {
		return nil, nil, 0, errors.New("there are no verified catalog lines to copy against")
	}
	i := 0
	for fi, f := range files {
		if cut && i >= len(verified) {
			// The anchor was reached in an earlier file. This one is after it: untrusted text, which is not inspected (a thief may have stripped its final newline or
			// written anything else to stop a restore with a refusal) and is not copied. Its rows are counted for the message (C1R-SEC-r2-3).
			dropped += countRows(f)
			continue
		}
		var kept [][]byte
		extra := 0
		rows := bytes.Split(f, []byte("\n"))
		// A file that ends without its newline holds a write that was cut: catalog.Verify ignores that text, so it is no row here and is not copied
		// (C1R-SEC-r1-4). In a file that is not the newest it cannot be before the anchor (catalog.ErrTornMiddle), so there it is a change; after the anchor of a
		// cut chain it is untrusted text like the rows around it.
		partial := false
		if n := len(rows); n > 0 && len(rows[n-1]) > 0 {
			rows, partial = rows[:n-1], true
		}
		for _, row := range rows {
			if len(bytes.TrimSpace(row)) == 0 {
				continue
			}
			if i >= len(verified) {
				if !cut {
					return nil, nil, 0, errCatalogChanged
				}
				extra++
				continue
			}
			l, perr := catalog.ParseLine(row)
			if perr != nil {
				return nil, nil, 0, errCatalogChanged
			}
			a, aerr := json.Marshal(l)
			b, berr := json.Marshal(verified[i])
			if aerr != nil || berr != nil || !bytes.Equal(a, b) {
				return nil, nil, 0, errCatalogChanged
			}
			kept = append(kept, row)
			i++
		}
		if partial && fi != len(files)-1 && !(cut && i >= len(verified)) {
			return nil, nil, 0, fmt.Errorf("%w: %s lacks its final newline before the anchor, and it is not the newest file", errCatalogChanged, filepath.Base(names[fi]))
		}
		torn := partial
		dropped += extra
		switch {
		case extra == 0 && !torn:
			outNames, outFiles = append(outNames, names[fi]), append(outFiles, f)
		case len(kept) > 0:
			var nb []byte
			for _, r := range kept {
				nb = append(append(nb, r...), '\n')
			}
			outNames, outFiles = append(outNames, names[fi]), append(outFiles, nb)
		}
	}
	if i != len(verified) {
		return nil, nil, 0, errCatalogChanged
	}
	return outNames, outFiles, dropped, nil
}

// countRows is the number of non-empty lines of text that is not read as rows.
func countRows(b []byte) int {
	n := 0
	for _, r := range bytes.Split(b, []byte("\n")) {
		if len(bytes.TrimSpace(r)) > 0 {
			n++
		}
	}
	return n
}

var errCatalogChanged = errors.New("the catalog files are not the lines that were verified: they changed after the verification, and nothing was copied")

var errServerChainForeign = errors.New("the repository of this server holds a catalog that does not begin with the verified chain cut at --last (something wrote a line in it after it was emptied, such as the per-minute WAL run): the restore would sign its lines on a chain that does not link to the owner's, and nothing was changed. The lines in it are not the owner's: move the directory aside, with nothing left at its path, and run restore full --resume again with the same --repo and --last. Do not give the moved directory as --repo")

// serverChainStartsWith says that the rows of the catalog files in repo begin with the verified lines, in order, compared by their encoding as trimToVerified
// does. Rows after them are not judged: they are what this run's own drain appended. A repository with fewer rows, or a different first row, is another chain.
func serverChainStartsWith(repo string, verified []catalog.Line) error {
	files, err := catalog.ReadFiles(repo)
	if err != nil {
		return err
	}
	i := 0
	for _, f := range files {
		for _, row := range bytes.Split(f, []byte("\n")) {
			if len(bytes.TrimSpace(row)) == 0 {
				continue
			}
			if i >= len(verified) {
				return nil
			}
			l, perr := catalog.ParseLine(row)
			if perr != nil {
				return errServerChainForeign
			}
			a, aerr := json.Marshal(l)
			b, berr := json.Marshal(verified[i])
			if aerr != nil || berr != nil || !bytes.Equal(a, b) {
				return errServerChainForeign
			}
			i++
		}
	}
	if i < len(verified) {
		return errServerChainForeign
	}
	return nil
}

// RestoresNotIn counts the restores that the catalog of repo records and the verified lines do not. A restore makes a new timeline and writes its
// `restore` line into the repository of this server, never into a --repo copy; a restore from a copy that lacks the line would choose that timeline
// again, and its history file and segments would collide with the ones already there (BACKUPFIX-C1-2). A restore is told by its timeline and its two
// times, which a carried copy of its line repeats. A row that does not parse is passed over: this only refuses, and verify judges the files.
func RestoresNotIn(repo string, verified []catalog.Line) (int, error) {
	type one struct {
		timeline          int
		promoted, stopped string
	}
	known := map[one]bool{}
	for _, l := range verified {
		if l.Kind == catalog.KindRestore && l.Restore != nil {
			known[one{l.Restore.Timeline, l.Restore.PromotedAt, l.Restore.StoppedAt}] = true
		}
	}
	files, err := catalog.ReadFiles(repo)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	missing := map[one]bool{}
	for _, f := range files {
		for _, row := range bytes.Split(f, []byte("\n")) {
			l, perr := catalog.ParseLine(row)
			if perr != nil || l.Kind != catalog.KindRestore || l.Restore == nil {
				continue
			}
			if k := (one{l.Restore.Timeline, l.Restore.PromotedAt, l.Restore.StoppedAt}); !known[k] {
				missing[k] = true
			}
		}
	}
	return len(missing), nil
}

// SegmentsBeyond counts the WAL segments that the catalog of repo names past the newest one of their timeline among read: what a recovery
// from read leaves out of that repository. Like RestoresNotIn it does not verify repo, since the number is only told.
func SegmentsBeyond(repo string, read []catalog.Line) (int, error) {
	files, err := catalog.ReadFiles(repo)
	if errors.Is(err, os.ErrNotExist) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var held []catalog.Line
	for _, f := range files {
		for _, row := range bytes.Split(f, []byte("\n")) {
			if l, perr := catalog.ParseLine(row); perr == nil {
				held = append(held, l)
			}
		}
	}
	always := func(catalog.Line) bool { return true }
	reached, n := indexWAL(read, always), 0
	for tl, t := range indexWAL(held, always) {
		have := reached[tl]
		if have == nil {
			continue
		}
		end := have.idx[len(have.idx)-1]
		for _, at := range t.idx {
			if at > end {
				n++
			}
		}
	}
	return n, nil
}

// HoldsOwnCatalog says whether repo already has catalog files that are not a half-made copy: the chain of this server, which the catalog writer of step 10
// extends and which a run with --repo never verified (C1R-SEC-r1-3). A directory that is missing or has no catalog file is empty, and the copy of step 4 seeds it.
func HoldsOwnCatalog(repo string) (bool, error) {
	names, err := catalog.ListFiles(repo)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if len(names) == 0 {
		return false, nil
	}
	if _, err := os.Lstat(filepath.Join(repo, copyMarker)); err == nil {
		return false, nil
	}
	return true, nil
}

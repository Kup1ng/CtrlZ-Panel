package restore

import (
	"bytes"
	"encoding/json"
	"errors"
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
// A repository that has files and no marker is the server's own chain and is left alone; one that has the marker is a copy that was cut, and
// the run brings the missing files and removes the marker. Only the monthly files move: the objects stay in the directory that --repo names,
// which this run reads and never writes.
func copyCatalog(from, to string, verified []catalog.Line) (copied int, err error) {
	if to == "" || to == from {
		return 0, nil
	}
	if err := os.MkdirAll(to, 0o750); err != nil {
		return 0, err
	}
	root, err := os.OpenRoot(to)
	if err != nil {
		return 0, err
	}
	defer root.Close()
	have, err := catalog.ListFiles(to)
	if err != nil {
		return 0, err
	}
	marker, merr := root.ReadFile(copyMarker)
	resuming := merr == nil
	if merr != nil && !errors.Is(merr, os.ErrNotExist) {
		return 0, merr
	}
	if len(have) > 0 && !resuming {
		return 0, nil // the server's own chain
	}
	names, err := catalog.ListFiles(from)
	if err != nil {
		return 0, err
	}
	if len(names) == 0 {
		return 0, errors.New("the catalog of --repo holds no file")
	}
	list := strings.Join(names, "\n") + "\n"
	if resuming && string(marker) != list {
		return 0, errors.New("a copy of another catalog was cut in this repository; remove its files and the marker by hand")
	}
	data, err := catalog.ReadFiles(from)
	if err != nil {
		return 0, err
	}
	// The files are read here a second time, after the chain was verified from them, and the directory may be one that another process writes (an offline
	// copy on a mounted disk). What is copied is judged against the verified lines, so a file that changed in between never reaches this server's chain
	// (C1R-SEC-r2-4).
	if err := sameAsVerified(data, verified); err != nil {
		return 0, err
	}
	if !resuming {
		if err := writeRooted(root, copyMarker, []byte(list), 0o640); err != nil {
			return 0, err
		}
	}
	for i, n := range names {
		base := filepath.Base(n)
		if _, err := root.Lstat(base); err == nil {
			continue // made whole by an earlier run: the name is final only after the rename
		} else if !errors.Is(err, os.ErrNotExist) {
			return copied, err
		}
		if err := writeRooted(root, base, data[i], 0o640); err != nil {
			return copied, err
		}
		copied++
	}
	if err := root.Remove(copyMarker); err != nil {
		return copied, err
	}
	return copied, nil
}

// sameAsVerified says that the rows of the files, in order, are the verified lines. A line is compared by its encoding, so a field that the verifier did not
// read cannot differ unseen.
func sameAsVerified(files [][]byte, verified []catalog.Line) error {
	if len(verified) == 0 {
		return errors.New("there are no verified catalog lines to copy against")
	}
	i := 0
	for _, f := range files {
		for _, row := range bytes.Split(f, []byte("\n")) {
			if len(bytes.TrimSpace(row)) == 0 {
				continue
			}
			l, err := catalog.ParseLine(row)
			if err != nil || i >= len(verified) {
				return errCatalogChanged
			}
			a, aerr := json.Marshal(l)
			b, berr := json.Marshal(verified[i])
			if aerr != nil || berr != nil || !bytes.Equal(a, b) {
				return errCatalogChanged
			}
			i++
		}
	}
	if i != len(verified) {
		return errCatalogChanged
	}
	return nil
}

var errCatalogChanged = errors.New("the catalog files are not the lines that were verified: they changed after the verification, and nothing was copied")

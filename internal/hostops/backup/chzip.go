package backup

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
)

// ZipCounts is the number of rows a ClickHouse backup zip holds for each table of the set: the sum of the `count.txt` of every part,
// at data/ctrlz/<table>/<part>/count.txt. ClickHouse writes that file per part, so the sum is count() of the table without a server (check 7
// of the rehearsal compares the staged table with it, 9.10). The zip lies on the volume that the clickhouse container writes, so it is read as
// hostile input: opened through an os.Root (no link is followed, no FIFO waited on), a regular file, at most maxZipEntries entries, a count
// file of at most 32 bytes and decimal digits only. A table that is not of the set is ignored.
const maxZipEntries = 1 << 20

var countEntryRe = regexp.MustCompile(`^data/ctrlz/([a-z0-9_]{1,64})/[^/]{1,128}/count\.txt$`)

// entryOpener is the one method of a zip entry that is used here. The keyring lint (TestEverySealBindsAnAADFunction) cannot type the standard
// library's zip.File, and an Open on a value it cannot type might be the key ring's, so the entry is read through a type this repository declares.
type entryOpener interface{ Open() (io.ReadCloser, error) }

// ZipCounts reads dir/name. The error text holds no byte of the zip.
func ZipCounts(dir, name string) (map[string]int64, error) {
	rows, _, err := zipTotals(dir, name)
	return rows, err
}

// ZipParts is the number of parts of each table that hold a row: the number of count.txt files above zero. A staged table that was restored from the zip has exactly
// this many parts until a merge joins two of them, which is how check 7 tells a merged table (whose count() is lower for a SummingMergeTree) from a wrong one.
func ZipParts(dir, name string) (map[string]int64, error) {
	_, parts, err := zipTotals(dir, name)
	return parts, err
}

func zipTotals(dir, name string) (map[string]int64, map[string]int64, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|untrustedOpenFlags, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("backup: the ClickHouse copy cannot be opened: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return nil, nil, errors.New("backup: the ClickHouse copy is not a plain file or is empty")
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return nil, nil, errors.New("backup: the ClickHouse copy is not a zip")
	}
	if len(zr.File) > maxZipEntries {
		return nil, nil, errors.New("backup: the ClickHouse zip has too many entries")
	}
	known := map[string]bool{}
	counts, parts := map[string]int64{}, map[string]int64{}
	for _, t := range CHBackupTables() {
		known[t] = true
		counts[t], parts[t] = 0, 0
	}
	for _, e := range zr.File {
		m := countEntryRe.FindStringSubmatch(e.Name)
		if m == nil || !known[m[1]] {
			continue
		}
		if e.UncompressedSize64 > 32 {
			return nil, nil, errors.New("backup: a count file of the ClickHouse zip is too large")
		}
		var entry entryOpener = e
		rc, err := entry.Open()
		if err != nil {
			return nil, nil, errors.New("backup: a count file of the ClickHouse zip does not open")
		}
		b, err := io.ReadAll(io.LimitReader(rc, 33))
		_ = rc.Close()
		if err != nil || len(b) > 32 {
			return nil, nil, errors.New("backup: a count file of the ClickHouse zip does not read")
		}
		for _, c := range b {
			if c < '0' || c > '9' {
				// ClickHouse writes a bare decimal with no newline; anything else is not its file.
				return nil, nil, errors.New("backup: a count file of the ClickHouse zip is not a decimal number")
			}
		}
		n, err := strconv.ParseInt(string(b), 10, 64)
		if err != nil {
			return nil, nil, errors.New("backup: a count file of the ClickHouse zip is not a number")
		}
		if counts[m[1]] > (1<<62)-n {
			return nil, nil, errors.New("backup: the counts of the ClickHouse zip overflow")
		}
		counts[m[1]] += n
		if n > 0 {
			parts[m[1]]++
		}
	}
	return counts, parts, nil
}

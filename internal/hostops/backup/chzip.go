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

// partEntryRe names the part directory of any file of a table, so the parts that the zip holds are counted whether or not their count.txt was written.
var partEntryRe = regexp.MustCompile(`^data/ctrlz/([a-z0-9_]{1,64})/([^/]{1,128})/[^/]+`)

// maxZipParts bounds the distinct parts that are remembered, so a hostile zip cannot make that set grow with its entries.
const maxZipParts = 1 << 18

var countEntryRe = regexp.MustCompile(`^data/ctrlz/([a-z0-9_]{1,64})/[^/]{1,128}/count\.txt$`)

// entryOpener is the one method of a zip entry that is used here. The keyring lint (TestEverySealBindsAnAADFunction) cannot type the standard
// library's zip.File, and an Open on a value it cannot type might be the key ring's, so the entry is read through a type this repository declares.
type entryOpener interface{ Open() (io.ReadCloser, error) }

// ZipCounts reads dir/name. The error text holds no byte of the zip.
func ZipCounts(dir, name string) (map[string]int64, error) {
	t, err := zipTotals(dir, name)
	return t.rows, err
}

// ZipParts is the number of parts of each table that hold a row: the number of count.txt files above zero. A staged table that was restored from the zip has exactly
// this many parts until a merge joins two of them, which is how check 7 tells a merged table (whose count() is lower for a SummingMergeTree) from a wrong one.
func ZipParts(dir, name string) (map[string]int64, error) {
	t, err := zipTotals(dir, name)
	return t.parts, err
}

// zipSums is what zipTotals read from a zip. dirs is the number of distinct part directories of each table. deduped is true when a table has more part
// directories than count.txt files: ClickHouse then wrote the files of equal size and checksum once and left references in `.backup` (the default
// `deduplicate_files = 1` of every set written before CHBackupSettings, JN3-1), so rows and parts are lower bounds and no proof of the table.
type zipSums struct {
	rows, parts, dirs map[string]int64
	deduped           bool            // some table is deduplicated
	dedupedTable      map[string]bool // which tables are: a table with a count.txt in every part is exact even in such a zip (JN4-3)
}

func zipTotals(dir, name string) (zipSums, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return zipSums{}, err
	}
	defer root.Close()
	f, err := root.OpenFile(name, os.O_RDONLY|untrustedOpenFlags, 0)
	if err != nil {
		return zipSums{}, fmt.Errorf("backup: the ClickHouse copy cannot be opened: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return zipSums{}, err
	}
	if !st.Mode().IsRegular() || st.Size() == 0 {
		return zipSums{}, errors.New("backup: the ClickHouse copy is not a plain file or is empty")
	}
	zr, err := zip.NewReader(f, st.Size())
	if err != nil {
		return zipSums{}, errors.New("backup: the ClickHouse copy is not a zip")
	}
	if len(zr.File) > maxZipEntries {
		return zipSums{}, errors.New("backup: the ClickHouse zip has too many entries")
	}
	known := map[string]bool{}
	counts, parts, dirs, files := map[string]int64{}, map[string]int64{}, map[string]int64{}, map[string]int64{}
	for _, t := range CHBackupTables() {
		known[t] = true
		counts[t], parts[t], dirs[t] = 0, 0, 0
	}
	seen := map[[2]string]bool{}
	for _, e := range zr.File {
		if pm := partEntryRe.FindStringSubmatch(e.Name); pm != nil && known[pm[1]] && !seen[[2]string{pm[1], pm[2]}] {
			if len(seen) >= maxZipParts {
				return zipSums{}, errors.New("backup: the ClickHouse zip has too many parts")
			}
			seen[[2]string{pm[1], pm[2]}] = true
			dirs[pm[1]]++
		}
		m := countEntryRe.FindStringSubmatch(e.Name)
		if m == nil || !known[m[1]] {
			continue
		}
		if e.UncompressedSize64 > 32 {
			return zipSums{}, errors.New("backup: a count file of the ClickHouse zip is too large")
		}
		var entry entryOpener = e
		rc, err := entry.Open()
		if err != nil {
			return zipSums{}, errors.New("backup: a count file of the ClickHouse zip does not open")
		}
		b, err := io.ReadAll(io.LimitReader(rc, 33))
		_ = rc.Close()
		if err != nil || len(b) > 32 {
			return zipSums{}, errors.New("backup: a count file of the ClickHouse zip does not read")
		}
		for _, c := range b {
			if c < '0' || c > '9' {
				// ClickHouse writes a bare decimal with no newline; anything else is not its file.
				return zipSums{}, errors.New("backup: a count file of the ClickHouse zip is not a decimal number")
			}
		}
		n, err := strconv.ParseInt(string(b), 10, 64)
		if err != nil {
			return zipSums{}, errors.New("backup: a count file of the ClickHouse zip is not a number")
		}
		if counts[m[1]] > (1<<62)-n {
			return zipSums{}, errors.New("backup: the counts of the ClickHouse zip overflow")
		}
		counts[m[1]] += n
		files[m[1]]++
		if n > 0 {
			parts[m[1]]++
		}
	}
	deduped := false
	dedupedTable := map[string]bool{}
	for t, d := range dirs {
		if d > files[t] {
			deduped = true
			dedupedTable[t] = true
		}
	}
	return zipSums{rows: counts, parts: parts, dirs: dirs, deduped: deduped, dedupedTable: dedupedTable}, nil
}

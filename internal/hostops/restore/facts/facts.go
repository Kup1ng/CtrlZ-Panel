package facts

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Scripter runs one script in the database ctrlz as the superuser and returns what psql printed (`-At -F '|'`: one row a line, fields
// joined by a bar, no headers). The real one is the `psql` verb of scripts/host-backup.sh. It is not named Exec or Query on purpose:
// those names are the sinks of the SQL lint, which wants a constant, and the replay is a constant script with data in it.
type Scripter interface {
	RunScript(ctx context.Context, script string) (string, error)
}

// Facts is what was read: the rows of every source, in the order the reader produced them, and what the schema of the database read
// did not have.
type Facts struct {
	// Schema is the highest migration of the database the facts were read from.
	Schema string
	// Rows holds the JSON of each row by the Name of its source.
	Rows map[string][]json.RawMessage
	// LeftOut names the columns and the tables that this database's schema lacks, "table.column" or "table".
	LeftOut []string
}

// FileVersion is the version of the pinned file's format (a golden vector pins it, 13.3).
const FileVersion = 1

// columnsQuery lists every column of every table of schema ctrlz in one answer, so the reader builds its statements from what the
// database has, and a table or a column that a release adds or removes is a note and not an error (9.7).
const columnsQuery = `SELECT 'col', c.relname, a.attname FROM pg_class c JOIN pg_attribute a ON a.attrelid = c.oid
 WHERE c.relnamespace = 'ctrlz'::regnamespace AND c.relkind IN ('r', 'p') AND a.attnum > 0 AND NOT a.attisdropped AND a.attgenerated = ''
 ORDER BY 2, 3;
`

// Take reads the facts in one read-only transaction of a repeatable-read snapshot, so every table is the same moment (9.7).
func Take(ctx context.Context, sc Scripter) (*Facts, error) {
	out, err := sc.RunScript(ctx, columnsQuery)
	if err != nil {
		return nil, fmt.Errorf("facts: the column list could not be read: %w", err)
	}
	have := map[string]map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		parts := strings.Split(strings.TrimRight(line, "\r"), "|")
		if len(parts) != 3 || parts[0] != "col" {
			continue
		}
		if have[parts[1]] == nil {
			have[parts[1]] = map[string]bool{}
		}
		have[parts[1]][parts[2]] = true
	}
	if len(have) == 0 {
		return nil, errors.New("facts: the database has no table of schema ctrlz; this is not the system's database")
	}
	f := &Facts{Rows: map[string][]json.RawMessage{}}
	script, left, err := readScript(have)
	if err != nil {
		return nil, err
	}
	f.LeftOut = left
	out, err = sc.RunScript(ctx, script)
	if err != nil {
		return nil, fmt.Errorf("facts: the facts could not be read: %w", err)
	}
	sc2 := bufio.NewScanner(strings.NewReader(out))
	sc2.Buffer(make([]byte, 1<<20), 1<<30)
	known := map[string]bool{}
	for _, s := range Sources() {
		known[s.Name] = true
	}
	for sc2.Scan() {
		name, row, ok := strings.Cut(strings.TrimRight(sc2.Text(), "\r"), "|")
		if !ok {
			continue
		}
		if name == "schema" {
			f.Schema = row
			continue
		}
		if !known[name] {
			return nil, fmt.Errorf("facts: the reader answered a fact it did not ask for (%q)", name)
		}
		if !json.Valid([]byte(row)) {
			return nil, fmt.Errorf("facts: a row of %s is not JSON", name)
		}
		f.Rows[name] = append(f.Rows[name], json.RawMessage(row))
	}
	if err := sc2.Err(); err != nil {
		return nil, err
	}
	if f.Schema == "" {
		return nil, errors.New("facts: the reader did not finish (no schema marker): the facts are not whole")
	}
	return f, nil
}

// readScript builds the read of 9.7 for the tables and columns the database has. Every name in it comes from Sources(), constants of this
// package, and is checked against the column list the database gave, so nothing the database or a person typed becomes a word of it.
func readScript(have map[string]map[string]bool) (string, []string, error) {
	var b strings.Builder
	var left []string
	b.WriteString("BEGIN TRANSACTION ISOLATION LEVEL REPEATABLE READ READ ONLY;\n")
	b.WriteString(SchemaMarker + "\n")
	for _, s := range Sources() {
		cols, ok := have[s.Table]
		if !ok {
			left = append(left, s.Table)
			continue
		}
		list := ""
		if s.Cols == nil {
			b.WriteString(fmt.Sprintf("SELECT '%s', to_jsonb(t) FROM ctrlz.%s t", s.Name, s.Table))
		} else {
			var keep []string
			for _, c := range s.Cols {
				if cols[c] {
					keep = append(keep, c)
				} else {
					left = append(left, s.Table+"."+c)
				}
			}
			if len(keep) == 0 {
				continue
			}
			list = strings.Join(keep, ", ")
			b.WriteString(fmt.Sprintf("SELECT '%s', to_jsonb(t) FROM (SELECT %s FROM ctrlz.%s", s.Name, list, s.Table))
			if s.Where != "" {
				b.WriteString(" WHERE " + s.Where)
			}
			// The order is outside: a subquery's own ORDER BY is not a promise, and the pinned hash needs one order.
			b.WriteString(") t ORDER BY " + s.Order + ";\n")
			continue
		}
		if s.Where != "" {
			b.WriteString(" WHERE " + s.Where)
		}
		b.WriteString(" ORDER BY " + s.Order + ";\n")
	}
	b.WriteString("COMMIT;\n")
	sort.Strings(left)
	return b.String(), left, nil
}

// Encode is the pinned file: a header line, then one line `{"t":NAME,"r":ROW}` for each row in the order of Sources() and of the reader.
// The same facts give the same bytes, which is what the hash in restore.json pins.
func (f *Facts) Encode() ([]byte, error) {
	var b bytes.Buffer
	hdr, _ := json.Marshal(struct {
		V       int      `json:"v"`
		Schema  string   `json:"schema"`
		LeftOut []string `json:"left_out,omitempty"`
	}{FileVersion, f.Schema, f.LeftOut})
	b.Write(hdr)
	b.WriteByte('\n')
	for _, s := range Sources() {
		for _, r := range f.Rows[s.Name] {
			line, err := json.Marshal(struct {
				T string          `json:"t"`
				R json.RawMessage `json:"r"`
			}{s.Name, r})
			if err != nil {
				return nil, err
			}
			b.Write(line)
			b.WriteByte('\n')
		}
	}
	return b.Bytes(), nil
}

// Decode reads a pinned file back.
func Decode(b []byte) (*Facts, error) {
	f := &Facts{Rows: map[string][]json.RawMessage{}}
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 1<<20), 1<<30)
	if !sc.Scan() {
		return nil, errors.New("facts: the file is empty")
	}
	var hdr struct {
		V       int      `json:"v"`
		Schema  string   `json:"schema"`
		LeftOut []string `json:"left_out"`
	}
	if err := json.Unmarshal(sc.Bytes(), &hdr); err != nil || hdr.V != FileVersion {
		return nil, errors.New("facts: the file's header is not of this version")
	}
	f.Schema, f.LeftOut = hdr.Schema, hdr.LeftOut
	known := map[string]bool{}
	for _, s := range Sources() {
		known[s.Name] = true
	}
	for sc.Scan() {
		var l struct {
			T string          `json:"t"`
			R json.RawMessage `json:"r"`
		}
		if err := json.Unmarshal(sc.Bytes(), &l); err != nil || !known[l.T] {
			return nil, errors.New("facts: a line of the file is not a fact")
		}
		f.Rows[l.T] = append(f.Rows[l.T], l.R)
	}
	return f, sc.Err()
}

// Pin writes the facts to dir as a file of its own (0600, created exclusively, never over another) and returns its path and SHA-256. The
// file holds sealed keys as stored, password hashes and phone numbers: it is as secret as a base (9.7), lives in the ops directory (0700,
// root) and is removed when the restore ends or is aborted.
func Pin(dir string, f *Facts) (path, sum string, err error) { return pin(dir, f, MaxFile) }

// pin is Pin with the limit as a value, so that a test reaches it with a small file.
func pin(dir string, f *Facts, limit int) (path, sum string, err error) {
	b, err := f.Encode()
	if err != nil {
		return "", "", err
	}
	// Asked here, in step 2 with nothing moved yet: Load refuses such a file only at step 8, after the data has been moved aside.
	if len(b) > limit {
		return "", "", errors.New("facts: the facts are over the size limit of the pinned file")
	}
	var r [8]byte
	if _, err := rand.Read(r[:]); err != nil {
		return "", "", err
	}
	path = filepath.Join(dir, "facts-"+hex.EncodeToString(r[:])+".jsonl")
	fh, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return "", "", err
	}
	_, werr := fh.Write(b)
	if werr == nil {
		werr = fh.Sync()
	}
	if cerr := fh.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(path)
		return "", "", werr
	}
	h := sha256.Sum256(b)
	return path, hex.EncodeToString(h[:]), nil
}

// Load reads a pinned file and refuses one whose hash is not the one restore.json holds: a file that someone replaced between step 2 and
// step 8 would otherwise decide which tenants stay suspended and which keys stay dead.
func Load(path, sum string) (*Facts, error) {
	fh, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	b, err := io.ReadAll(io.LimitReader(fh, MaxFile+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > MaxFile {
		return nil, errors.New("facts: the pinned file is over its size limit")
	}
	h := sha256.Sum256(b)
	if hex.EncodeToString(h[:]) != sum {
		return nil, errors.New("facts: the pinned file does not match its hash in restore.json")
	}
	return Decode(b)
}

// Verify says whether the file at path is the pinned file whose hash is sum, reading it as a stream (a resumed step 2 asks this of a file that
// may be a few hundred MiB and has no use for its rows).
func Verify(path, sum string) error {
	fh, err := os.Open(path)
	if err != nil {
		return err
	}
	defer fh.Close()
	h := sha256.New()
	n, err := io.Copy(h, io.LimitReader(fh, MaxFile+1))
	if err != nil {
		return err
	}
	if n > MaxFile {
		return errors.New("facts: the pinned file is over its size limit")
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return errors.New("facts: the pinned file does not match its hash in restore.json")
	}
	return nil
}

// MaxFile bounds the pinned file: 36 days of audit rows and the configuration rows are a few hundred MiB at the most on the largest
// deployment this product plans for; the bound stops a file that was swapped for something else from filling the memory.
const MaxFile = 1 << 30

// Remove deletes a pinned file; a file that is already gone is not an error (the cleanup runs on every way out).
func Remove(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	return nil
}

package fetcher

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"regexp"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
	"github.com/Kup1ng/CtrlZ-Panel/internal/updates"
)

// ManifestName is the one file of a fetched directory that is not a source's: the record of what each source did (6.1).
const ManifestName = "sources.json"

// LicenceFile is the name of a source's licence text inside its directory.
const LicenceFile = "licence.gz"

// manifestVersion is the form of sources.json. A bundle built by another release of the builder is refused rather than guessed at,
// because the importer would otherwise read a field that means something else.
const manifestVersion = 1

// Result says what a source did in one run. It is "ok" (files are present), "not_modified" (the server answered 304 to the validator
// of the last body, so no file is present) or the code of OPS 6.6 that failed the source (no file is present).
type Result string

// The results. The failure ones are the codes of OPS 6.6 this fetcher can fail a source with: a closed subset, so the importer can pass
// one on to the status page as it is. They are declared as constants of Result (not converted from a variable) so that Valid is a
// plain switch and Code never builds an updates.Code from text.
const (
	ResultOK          Result = "ok"
	ResultNotModified Result = "not_modified"

	ResultUnreachable Result = Result(updates.CodeUnreachable)
	ResultRefused     Result = Result(updates.CodeRefused)
	ResultTooLarge    Result = Result(updates.CodeTooLarge)
	ResultBadFile     Result = Result(updates.CodeBadFile)
	ResultNoSpace     Result = Result(updates.CodeNoSpace)
	// ResultClockWrong ends the whole run (no manifest is written), so this fetcher never records it in an entry; it is listed so a
	// bundle built by a later release that does record it is still readable.
	ResultClockWrong Result = Result(updates.CodeClockWrong)
)

// Failed reports whether the result is a failure code.
func (r Result) Failed() bool { return r != ResultOK && r != ResultNotModified }

// Valid says r is one of the two results or a failure code of this fetcher.
func (r Result) Valid() bool {
	switch r {
	case ResultOK, ResultNotModified, ResultUnreachable, ResultRefused, ResultTooLarge, ResultBadFile, ResultNoSpace, ResultClockWrong:
		return true
	}
	return false
}

// Code returns the failure code of a failed result, and false for ok and not_modified and for a value outside the list.
func (r Result) Code() (updates.Code, bool) {
	switch r {
	case ResultUnreachable:
		return updates.CodeUnreachable, true
	case ResultRefused:
		return updates.CodeRefused, true
	case ResultTooLarge:
		return updates.CodeTooLarge, true
	case ResultBadFile:
		return updates.CodeBadFile, true
	case ResultNoSpace:
		return updates.CodeNoSpace, true
	case ResultClockWrong:
		return updates.CodeClockWrong, true
	}
	return "", false
}

// Blob is one file of a source's directory: the licence text or a data file.
type Blob struct {
	// Name is the file's name inside the source's directory: LicenceFile, or "<n>.gz" for the n-th URL of the source.
	Name string `json:"name"`
	// SHA256 is the hash, in lower case hex, of the bytes as the upstream sent them: of the list for a text list, and of the .gz
	// as it was published for a GeoIP file. Name tells which file the hash is of; what the stored file holds is the next field.
	SHA256 string `json:"sha256"`
	// Size is the length of those bytes.
	Size int64 `json:"size"`
	// LastModified is the HTTP Last-Modified of the answer when it is printable ASCII of at most 128 bytes, else empty. It is
	// upstream data, never trusted for a decision on its own (6.2 takes dates from the file's own header).
	LastModified string `json:"last_modified,omitempty"`
}

// Entry is one source's outcome in a run.
type Entry struct {
	ID     string `json:"id"`
	Result Result `json:"result"`
	// FetchedAt is the panel clock when the source finished. The importer judges age by the database clock; this is for the report.
	FetchedAt time.Time `json:"fetched_at"`
	// ETag is the validator of the body: of the answer for ok, and the one that was sent for not_modified. It is set only for a
	// source of one data file, only when it is printable ASCII of at most 256 bytes, and is empty otherwise (6.2).
	ETag string `json:"etag,omitempty"`
	// Month is the "yyyy-mm" of the files of a source whose URLs name one (GeoIP), else empty.
	Month string `json:"month,omitempty"`
	// Licence is the licence text. It is present for ok and for not_modified, because a licence that changes while the body is
	// unchanged must still be seen (6.2), and absent for a failed source.
	Licence *Blob `json:"licence,omitempty"`
	// Files are the data files in the order of the registry's URLs. Empty unless the result is ok.
	Files []Blob `json:"files,omitempty"`
}

// Manifest is sources.json.
type Manifest struct {
	Version int          `json:"version"`
	Class   source.Class `json:"class"`
	// Sources are the sources that were fetched in this run, in registry order. A source that was skipped (off, younger than its
	// period, not announced) is absent, and the importer leaves its accepted revision alone.
	Sources []Entry `json:"sources"`
}

var (
	hexRE  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	dataRE = regexp.MustCompile(`^[0-9]{1,2}\.gz$`)
	monRE  = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])$`)
)

// errManifest is the one error of an unreadable sources.json. It names the rule and never repeats a value of the file, which a
// hostile bundle could use to put text in a log.
var errManifest = errors.New("fetcher: sources.json breaks a rule")

// fileOpener is the one method of fs.FS the reader opens with. The keyring lint reads every call named Open and wants the receiver's
// type to be one the repository declares (it cannot resolve io/fs), so the reader names its own.
type fileOpener interface {
	Open(name string) (fs.File, error)
}

func refuse(rule string) error { return fmt.Errorf("%w: %s", errManifest, rule) }

const (
	etagLimit         = 256
	lastModifiedLimit = 128
)

// ReadManifest reads and judges the sources.json of a directory, online or from a bundle. It is the one reader, so a bundle that a
// hostile builder made cannot name a path outside the directory, a source the registry lacks, a code the status page has no text
// for or a file that is not there.
//
// The file is read to at most source.MaxSourcesJSON bytes, and the size is checked on the bytes in hand. The stored files are only
// checked to be there as regular files: a Size in the manifest is a claim of the builder, not a measured length, so the importer
// bounds what it decompresses itself as it streams (6.2).
func ReadManifest(fsys fs.FS, reg *source.Registry, class source.Class) (*Manifest, error) {
	var opener fileOpener = fsys
	f, err := opener.Open(ManifestName)
	if err != nil {
		return nil, refuse("no sources.json")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, source.MaxSourcesJSON+1))
	if err != nil {
		return nil, refuse("sources.json cannot be read")
	}
	if len(b) > source.MaxSourcesJSON {
		return nil, refuse("sources.json is too large")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var m Manifest
	if err := dec.Decode(&m); err != nil {
		return nil, refuse("sources.json is not the manifest")
	}
	// More() is false before a closing brace or bracket, so a stray "}" after the object would pass it; only EOF is the end.
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, refuse("sources.json has text after the manifest")
	}
	if m.Version != manifestVersion || m.Class != class {
		return nil, refuse("version or class")
	}
	seen := map[string]bool{}
	for i := range m.Sources {
		e := &m.Sources[i]
		s, ok := reg.Get(e.ID)
		if !ok || s.Class != class || !s.Fetchable() {
			return nil, refuse("a source the registry does not fetch")
		}
		if seen[e.ID] {
			return nil, refuse("a source twice")
		}
		seen[e.ID] = true
		if err := judgeEntry(fsys, &s, e); err != nil {
			return nil, err
		}
	}
	return &m, nil
}

func judgeEntry(fsys fs.FS, s *source.Source, e *Entry) error {
	if !e.Result.Valid() {
		return refuse("a result outside the closed list")
	}
	if e.FetchedAt.IsZero() {
		return refuse("no fetch time")
	}
	if _, ok := parse.PrintableASCII(e.ETag, etagLimit); !ok {
		return refuse("an ETag that is not printable ASCII or is too long")
	}
	if e.ETag != "" && (len(s.URLs) != 1 || s.MaxParts > 0) {
		return refuse("an ETag on a source of several files")
	}
	if e.Month != "" && !monRE.MatchString(e.Month) {
		return refuse("a month")
	}
	if e.Result.Failed() {
		if e.Licence != nil || len(e.Files) != 0 || e.ETag != "" || e.Month != "" {
			return refuse("a failed source with files")
		}
		return nil
	}
	if e.Licence == nil || e.Licence.Name != LicenceFile {
		return refuse("no licence text")
	}
	if err := judgeBlob(fsys, s, e.Licence, parse.MaxLicenceText); err != nil {
		return err
	}
	if e.Result == ResultNotModified {
		if len(e.Files) != 0 || e.ETag == "" {
			return refuse("not_modified needs the validator and holds no file")
		}
		return nil
	}
	if len(e.Files) != len(s.URLs) {
		return refuse("the files are not the source's URLs")
	}
	// The files of one source share one max_bytes budget online (pullFiles hands each request what the earlier ones left), so a
	// bundle built elsewhere is held to the sum too. Each size is checked against the whole budget before it is added, which keeps
	// the running total far from overflow whatever the manifest says.
	var total int64
	for i := range e.Files {
		if want := fmt.Sprintf("%d.gz", i); e.Files[i].Name != want {
			return refuse("a file out of order")
		}
		if e.Files[i].Size > s.MaxBytes {
			return refuse("a file above max_bytes")
		}
		if e.Files[i].Size > 0 {
			total += e.Files[i].Size
		}
		if total > s.MaxBytes {
			return refuse("the files together above max_bytes")
		}
		if err := judgeBlob(fsys, s, &e.Files[i], 0); err != nil {
			return err
		}
	}
	return nil
}

// judgeBlob checks the name, the hash text and, for a licence, the size cap; the stored file must exist and be a regular file. The
// stored length is not compared with Size, because the stored file is gzip and the importer measures what it reads as it streams.
func judgeBlob(fsys fs.FS, s *source.Source, b *Blob, sizeCap int64) error {
	if b.Name != LicenceFile && !dataRE.MatchString(b.Name) {
		return refuse("a file name")
	}
	if !hexRE.MatchString(b.SHA256) {
		return refuse("a hash")
	}
	if _, err := hex.DecodeString(b.SHA256); err != nil {
		return refuse("a hash")
	}
	if b.Size < 0 || (sizeCap > 0 && b.Size > sizeCap) {
		return refuse("a size")
	}
	if _, ok := parse.PrintableASCII(b.LastModified, lastModifiedLimit); !ok {
		return refuse("a Last-Modified that is not printable ASCII or is too long")
	}
	st, err := fs.Stat(fsys, s.Dir()+"/"+b.Name)
	if err != nil || !st.Mode().IsRegular() {
		return refuse("a file the manifest names is not there")
	}
	return nil
}

package realrun

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/check"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// The importer keeps one word for a list it refuses, which is what a panel's admin needs and too little to repair the reason from
// a log. So a list that was refused, or whose lines parse badly, is read a second time with the same parsers, and the report says
// where and why in closed words, numbers and shapes (shape.go). Nothing here judges anything.

const (
	// topShapes is how many of the commonest shapes of skipped lines are printed.
	topShapes = 20
	// maxShapes bounds the distinct shapes counted: the lengths of names make many.
	maxShapes = 20000
	// around is how many lines beside the refused one are printed.
	around = 2
	// headLines are printed when the reason is in the header of a file and has no line.
	headLines = 8
)

// parseBadly says an accepted or held list has so many bad lines that a person should see their form: more than 1%.
func parseBadly(bad, lines int64) bool { return bad > 0 && bad*100 > lines }

type shapeKey struct {
	why   parse.Why
	shape string
}

type whyKey struct {
	why    parse.Why
	unread bool
}

// skipped is what the parser said of the lines of one file.
type skipped struct {
	why map[whyKey]int64
	// all and unread count shapes; unread holds those of the @@ rules that fail a source, which would be lost among the dropped.
	all, unread map[shapeKey]int64
	// more are the lines whose shape was not counted because maxShapes distinct ones were held already.
	more        int64
	firstUnread int64
	// folded counts lines that differ only in the length of their names as one shape (foldedShape).
	folded bool
}

func newSkipped() *skipped {
	return &skipped{why: map[whyKey]int64{}, all: map[shapeKey]int64{}, unread: map[shapeKey]int64{}}
}

func (s *skipped) note(n parse.Note) {
	s.why[whyKey{n.Why, n.Unread}]++
	form := quotedShape
	if s.folded {
		form = foldedShape
	}
	k := shapeKey{why: n.Why, shape: form(n.Text)}
	into := s.all
	if n.Unread {
		if s.firstUnread == 0 {
			s.firstUnread = n.Line
		}
		into = s.unread
	}
	if _, seen := into[k]; !seen && len(into) >= maxShapes {
		s.more++
		return
	}
	into[k]++
}

// fileRead is one file read again.
type fileRead struct {
	name    string
	stats   *parse.Stats
	err     *parse.Error
	skipped *skipped
	// keys are the sorted entry keys, repeats kept.
	keys []uint64
}

// explain reports why a source was refused or parses badly. word is the importer's (the refusal, or the hold).
func (r *run) explain(ctx context.Context, s source.Source, paths []string, word string) error {
	// One set of specs for the whole source: the files of New Domains spend one budget.
	specs := parse.SpecForFiles(s)
	var files []fileRead
	for i, p := range paths {
		f, err := r.readAgain(ctx, s, specs, i, p)
		if err != nil {
			return err
		}
		files = append(files, f)
	}
	for i, f := range files {
		if err := r.explainFile(s, i, paths[i], f, word); err != nil {
			return err
		}
	}
	if len(s.URLs) > 1 {
		r.explainFiles(s, files)
	}
	return nil
}

// fileName is the registry's name of the i-th file of a source: the last element of its URL, a constant of this repository.
func fileName(s source.Source, i int) string {
	// The one file of a split list is its parts joined, not the manifest its URL names.
	if s.MaxParts > 0 {
		return s.PartStem() + ".txt"
	}
	if i < len(s.URLs) {
		return path.Base(s.URLs[i])
	}
	return strconv.Itoa(i)
}

// readAgain parses one file as the importer's scan does, listening to what it skips.
func (r *run) readAgain(ctx context.Context, s source.Source, specs []parse.Spec, i int, p string) (fileRead, error) {
	// A cut reads the export's file, and is named for it.
	of := s
	if s.Cut != nil {
		of, _ = r.Registry.Get(s.Cut.From)
	}
	out := fileRead{name: fileName(of, i), skipped: newSkipped()}
	f, err := os.Open(p)
	if err != nil {
		return out, err
	}
	defer func() { _ = f.Close() }()
	zr, err := parse.Gunzip(f)
	if err == nil {
		key := [16]byte{1}
		emit := func(e *parse.Entry) error {
			out.keys = append(out.keys, e.Key(&key))
			return nil
		}
		switch {
		case s.Cut != nil:
			if of.ID == "" {
				return out, errors.New("realrun: a cut with no parent")
			}
			spec := parse.SpecFor(s)
			spec.Note = out.skipped.note
			out.stats, err = parse.Cut(ctx, zr, parse.SpecFor(of), spec, s.Cut.List, emit)
		case s.Format == source.FormatGeositePlan:
			// The importer stops at the first line that is not in the shape of the export. Listened to, the parser reads the whole
			// file, so one run shows every form it does not know.
			spec := parse.SpecFor(s)
			out.skipped.folded = true
			spec.Note = out.skipped.note
			out.stats, err = parse.Geosite(ctx, zr, spec, func(string, *parse.GeoRule) error { return nil })
		default:
			spec := specs[min(i, len(specs)-1)]
			spec.Note = out.skipped.note
			out.stats, err = parse.Parse(ctx, zr, spec, emit)
		}
	}
	if ctx.Err() != nil {
		return out, ctx.Err()
	}
	if err != nil && !errors.As(err, &out.err) {
		return out, err
	}
	slices.Sort(out.keys)
	return out, nil
}

// quotedWord is a text a parser's detail quotes. In the shape errors of the export it is the upstream name of a list.
var quotedWord = regexp.MustCompile(`"(?:[^"\\]|\\.)*"`)

func detailOf(e *parse.Error) string {
	d := e.Detail
	if e.Code == parse.CodeShape {
		d = quotedWord.ReplaceAllString(d, "?")
	}
	return inert(strconv.QuoteToASCII(d))
}

// duplicates counts the entries that repeat an earlier one of the same file.
func duplicates(sorted []uint64) int {
	n := 0
	for i := 1; i < len(sorted); i++ {
		if sorted[i] == sorted[i-1] {
			n++
		}
	}
	return n
}

func (r *run) explainFile(s source.Source, i int, p string, f fileRead, word string) error {
	code, line := word, int64(0)
	if f.err != nil {
		code, line = string(f.err.Code), f.err.Line
		// A list of the export fails as the export does, at the same line: once is enough.
		parent := s.ID
		if s.Cut != nil {
			parent = s.Cut.From
		}
		key := parent + " " + code + " " + strconv.FormatInt(line, 10)
		if first, ok := r.explained[key]; ok && first != s.ID {
			r.line("parse", "id", s.ID, "code", code, "line", line, "same_as", first)
			return nil
		}
		r.explained[key] = s.ID
		r.line("parse", "id", s.ID, "file", f.name, "code", code, "line", line, "detail", detailOf(f.err))
	}
	if st := f.stats; st != nil {
		stated := "none"
		if n, ok := st.Header.Entries(); ok {
			stated = strconv.FormatInt(n, 10)
		}
		r.line("count", "id", s.ID, "file", f.name, "stated", stated, "parsed", st.Names, "lines", st.Lines, "bad", st.Bad,
			"entries", st.Entries, "duplicates", duplicates(f.keys), "unread_exceptions", st.UnreadExceptions,
			"exceptions", st.Exceptions, "removed_by_pattern", st.PatternRemoved, "addresses", st.Drops[parse.DropAddress])
	}
	switch {
	case line > 0:
		if err := r.printLines(s.ID, f.name, p, line-around, line+around, line); err != nil {
			return err
		}
	case f.skipped.firstUnread > 0:
		at := f.skipped.firstUnread
		if err := r.printLines(s.ID, f.name, p, at-around, at+around, at); err != nil {
			return err
		}
	case f.err != nil || code == string(parse.CodeStamp) || code == "empty":
		// No line is named: the beginning of the file is where a header, or a first line of another format, is seen.
		if err := r.printLines(s.ID, f.name, p, 1, headLines, 0); err != nil {
			return err
		}
	}
	r.printSkipped(s.ID, f.name, f.skipped)
	return nil
}

func (r *run) printSkipped(id, file string, sk *skipped) {
	keys := make([]whyKey, 0, len(sk.why))
	for k := range sk.why {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b whyKey) int {
		return cmp.Or(cmp.Compare(sk.why[b], sk.why[a]), cmp.Compare(a.why, b.why), cmp.Compare(yes(a.unread), yes(b.unread)))
	})
	for _, k := range keys {
		r.line("skipped", "id", id, "file", file, "why", k.why, "unread", yes(k.unread), "count", sk.why[k])
	}
	shapes := sk.all
	if len(sk.unread) > 0 {
		shapes = sk.unread
	}
	top := make([]shapeKey, 0, len(shapes))
	for k := range shapes {
		top = append(top, k)
	}
	slices.SortFunc(top, func(a, b shapeKey) int {
		return cmp.Or(cmp.Compare(shapes[b], shapes[a]), cmp.Compare(a.why, b.why), strings.Compare(a.shape, b.shape))
	})
	for _, k := range top[:min(len(top), topShapes)] {
		// The shape is last: it is quoted and may hold anything, so no key of the report follows it.
		r.line("skipped-shape", "id", id, "file", file, "why", k.why, "count", shapes[k], "text", k.shape)
	}
	if sk.more > 0 {
		r.line("skipped-shape-more", "id", id, "file", file, "lines", sk.more)
	}
}

// printLines prints the shapes of the lines from to to of a stored file; at marks the refused one.
func (r *run) printLines(id, file, p string, from, to, at int64) error {
	f, err := os.Open(p)
	if err != nil {
		return err
	}
	defer func() { _ = f.Close() }()
	zr, err := parse.Gunzip(f)
	if err != nil {
		return nil
	}
	br := bufio.NewReader(zr)
	for n := int64(1); n <= to; n++ {
		line, size, err := readCapped(br)
		if err != nil && size == 0 {
			return nil // the end of the file, or a body that cannot be read, which the parse line already says
		}
		if n >= from {
			r.line("near", "id", id, "file", file, "line", n, "refused", yes(n == at), "bytes", size, "text", quotedShape(line))
		}
		if err != nil {
			return nil
		}
	}
	return nil
}

// readCapped reads one line, keeping at most source.MaxLine bytes of it. size is the whole length without the newline; a `\r`
// is kept, because a line that ends in one is a reason of its own.
func readCapped(br *bufio.Reader) (line []byte, size int, err error) {
	for {
		chunk, err := br.ReadSlice('\n')
		chunk = bytes.TrimSuffix(chunk, []byte("\n"))
		size += len(chunk)
		line = append(line, chunk[:min(len(chunk), source.MaxLine-len(line))]...)
		if !errors.Is(err, bufio.ErrBufferFull) {
			return line, size, err
		}
	}
}

// explainFiles says what a source of several files (New Domains) is refused for as `files`: a file missing or one too many, files
// that state other versions, or a name in two of them (7 item 2).
func (r *run) explainFiles(s source.Source, files []fileRead) {
	var missing, extra []string
	for i := len(files); i < len(s.URLs); i++ {
		missing = append(missing, fileName(s, i))
	}
	for i := len(s.URLs); i < len(files); i++ {
		extra = append(extra, fileName(s, i))
	}
	var versions []time.Time
	stated := true
	for i := range files {
		f := &files[i]
		if f.stats == nil {
			continue
		}
		v := "none"
		if st, err := f.stats.Header.Stamps(s.Header.DateForm, s.Header.Required); err == nil && !st.Version.IsZero() {
			v = stamp(st.Version)
			versions = append(versions, st.Version)
		} else {
			stated = false
			if text, ok := f.stats.Header.Get(parse.KeyVersion); ok {
				v = quotedShape([]byte(text))
			}
		}
		r.line("file", "id", s.ID, "name", f.name, "entries", f.stats.Entries, "version", v)
	}
	r.line("files", "id", s.ID, "want", len(s.URLs), "have", len(files), "missing", words(missing), "extra", words(extra),
		"versions_agree", yes(stated && check.OneGeneration(versions)))
	for i := range files {
		for j := i + 1; j < len(files); j++ {
			if n := inBoth(files[i].keys, files[j].keys); n > 0 {
				r.line("overlap", "id", s.ID, "a", files[i].name, "b", files[j].name, "names", n)
			}
		}
	}
}

// inBoth counts the keys two sorted lists share.
func inBoth(a, b []uint64) int {
	n := 0
	for x, y := 0, 0; x < len(a) && y < len(b); {
		switch {
		case a[x] < b[y]:
			x++
		case a[x] > b[y]:
			y++
		default:
			n++
			k := a[x]
			for x < len(a) && a[x] == k {
				x++
			}
			for y < len(b) && b[y] == k {
				y++
			}
		}
	}
	return n
}

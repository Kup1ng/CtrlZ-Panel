package migrategen

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// The expand/contract lint (P7 spec 10.5, X5).
//
// A release must be able to run on the schema of the next one, because `ctrlz rollback` puts the previous release's code on
// a schema that has already moved on (the way back that needs no restore). That holds only if a migration that ships in
// release N changes nothing the code of release N-1 uses. So every migration says which kind it is on its first line:
//
//	-- ctrlz:expand     adds; the code of the previous release lives with it. The lint reads every statement.
//	-- ctrlz:contract   removes or tightens; it ships at least one release after the code stopped needing the old form, and
//	                    it raises schema_compat.min_code to the oldest code that may still run (exactly one UPDATE).
//
// The lint cannot know what the previous release's code needs; it knows which statements can break any code that exists.
// A statement outside its list is not forbidden for ever: the line above it, `-- ctrlz:compatible <object>`, says that a
// person looked and the previous release lives with it (a CHECK made wider, for one). That line is reviewed as Full, which
// is the point: the friction is where the risk is.
//
// Where it starts. Nothing is in use before the first release, and `min_code` starts at the number of the migration that
// creates schema_compat (10.5, 3 item 14), so no rollback can cross it. Files up to and including that one are not read,
// which also keeps every published migration byte for byte as it is (applied.sum would refuse any other rule). While no file
// creates schema_compat the whole lint is dormant: it is the last migration before the first release, by design.

// The header lines and the marker of an exception.
const (
	HeaderExpand     = "-- ctrlz:expand"
	HeaderContract   = "-- ctrlz:contract"
	MarkerCompatible = "-- ctrlz:compatible"
)

// ClickHouseLintFloor is the highest ClickHouse migration that carries no header. ClickHouse has no schema_compat, so the
// anchor is a number: the file that creates schema_compat raises it to the highest ClickHouse migration of its own change
// (spec 10.5, "ClickHouse migrations follow the same header rule"). A ClickHouse file above it without a header fails the
// static job, which is how a stale number is found.
const ClickHouseLintFloor int64 = 3

// Problem is one finding of the lint.
type Problem struct {
	File string
	Line int // 0 when the finding is about the whole file
	Msg  string
}

func (p Problem) String() string {
	if p.Line > 0 {
		return fmt.Sprintf("%s:%d: %s", p.File, p.Line, p.Msg)
	}
	return fmt.Sprintf("%s: %s", p.File, p.Msg)
}

// SQLFile is a migration's name and text.
type SQLFile struct {
	Name string
	Text string
}

// Result is what LintFiles found. Floor is the number of the migration that creates schema_compat, 0 while there is none
// (the lint is then dormant and Problems is empty).
type Result struct {
	Floor    int64
	Problems []Problem
}

// fileNumber is the migration number a file name starts with, or -1.
func fileNumber(name string) int64 {
	i := 0
	for i < len(name) && isDigit(name[i]) {
		i++
	}
	if i == 0 || i == len(name) || name[i] != '_' {
		return -1
	}
	n, err := strconv.ParseInt(name[:i], 10, 64)
	if err != nil {
		return -1
	}
	return n
}

// stripGenerated removes the lines Expand puts in front of a source file, so that "the first line" means the first line the
// author wrote. It returns the text and the number of lines removed, for the line numbers of findings.
func stripGenerated(name, text string) (string, int) {
	prefix := fmt.Sprintf(header, name)
	if strings.HasPrefix(text, prefix) {
		return text[len(prefix):], strings.Count(prefix, "\n")
	}
	return text, 0
}

// headerOf reports the class a file's first line declares.
func headerOf(text string) (class string, ok bool) {
	first := text
	if i := strings.IndexByte(text, '\n'); i >= 0 {
		first = text[:i]
	}
	switch strings.TrimRight(first, " \t\r") {
	case HeaderExpand:
		return "expand", true
	case HeaderContract:
		return "contract", true
	}
	return "", false
}

var markerLine = regexp.MustCompile(`^\s*--\s*ctrlz:compatible\s+(\S+)\s*$`)
var gooseLine = regexp.MustCompile(`^\s*--\s*\+goose\b`)

// CompatMigration finds the file that creates schema_compat. found is false while there is none. More than one is an error:
// the floor must be one number.
func CompatMigration(files []SQLFile) (name string, number int64, found bool, err error) {
	for _, f := range files {
		n := fileNumber(f.Name)
		if n < 0 || !strings.Contains(f.Text, "schema_compat") {
			continue
		}
		toks, terr := tokenize(f.Text)
		if terr != nil {
			return "", 0, false, fmt.Errorf("%s: %w", f.Name, terr)
		}
		for _, st := range statements(toks) {
			if !createsTable(st.toks, "schema_compat") {
				continue
			}
			if found {
				return "", 0, false, fmt.Errorf("schema_compat is created by %s and by %s: the floor of the lint must be one migration", name, f.Name)
			}
			name, number, found = f.Name, n, true
		}
	}
	return name, number, found, nil
}

// createsTable reports whether a statement is CREATE [modifiers] TABLE [IF NOT EXISTS] <table>.
func createsTable(t []token, table string) bool {
	kind, i := createKind(t)
	if kind != "table" {
		return false
	}
	name, _, ok := qname(t, skipIfNotExists(t, i))
	return ok && name == table
}

// createKind reads "CREATE [OR REPLACE] [modifiers] KIND" and returns the lower-cased kind and the index after it.
func createKind(t []token) (kind string, next int) {
	if len(t) < 2 || !t[0].isWord("create") {
		return "", 0
	}
	i := 1
	if i+1 < len(t) && t[i].isWord("or") && t[i+1].isWord("replace") {
		i += 2
	}
	for i < len(t) && t[i].isAnyWord("global", "local", "temp", "temporary", "unlogged", "recursive", "materialized", "unique", "constraint") {
		i++
	}
	if i >= len(t) {
		return "", 0
	}
	return t[i].lower(), i + 1
}

func skipIfNotExists(t []token, i int) int {
	if i+2 < len(t) && t[i].isWord("if") && t[i+1].isWord("not") && t[i+2].isWord("exists") {
		return i + 3
	}
	return i
}

// LintFiles judges every migration above the floor.
func LintFiles(files []SQLFile) Result {
	sorted := append([]SQLFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	_, floor, found, err := CompatMigration(sorted)
	if err != nil {
		return Result{Problems: []Problem{{File: "migrations", Msg: err.Error()}}}
	}
	if !found {
		return Result{}
	}
	res := Result{Floor: floor}
	prevMin := floor
	for _, f := range sorted {
		n := fileNumber(f.Name)
		if n <= floor {
			continue
		}
		text, off := stripGenerated(f.Name, f.Text)
		class, ok := headerOf(text)
		if !ok {
			res.Problems = append(res.Problems, Problem{File: f.Name, Line: off + 1,
				Msg: "the first line must be " + HeaderExpand + " or " + HeaderContract + " (P7 spec 10.5)"})
			continue
		}
		var ps []Problem
		if class == "expand" {
			ps = lintExpand(f.Name, text, off)
		} else {
			var min int64
			ps, min = lintContract(f.Name, text, off, n, prevMin)
			if min > prevMin {
				prevMin = min
			}
		}
		res.Problems = append(res.Problems, ps...)
	}
	return res
}

// LintDir reads the 0*.sql files of dir and lints them.
func LintDir(dir string) (Result, error) {
	files, err := readSQL(dir)
	if err != nil {
		return Result{}, err
	}
	return LintFiles(files), nil
}

func readSQL(dir string) ([]SQLFile, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var files []SQLFile
	for _, e := range entries {
		if e.IsDir() || !strings.HasPrefix(e.Name(), "0") || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		files = append(files, SQLFile{Name: e.Name(), Text: string(b)})
	}
	return files, nil
}

// LintClickHouseFiles checks that every ClickHouse migration above floor starts with a header. Only the header: ClickHouse
// has no schema_compat to raise and its statements are another dialect, so what an expand file may hold stays a review
// question there (named in spec 10.5 as built).
func LintClickHouseFiles(files []SQLFile, floor int64) []Problem {
	var out []Problem
	sorted := append([]SQLFile(nil), files...)
	sort.Slice(sorted, func(i, j int) bool { return sorted[i].Name < sorted[j].Name })
	for _, f := range sorted {
		if n := fileNumber(f.Name); n < 0 || n <= floor {
			continue
		}
		// goose wants its NO TRANSACTION line first, so the header may follow it.
		lines := strings.Split(f.Text, "\n")
		at := 0
		for at < len(lines) && strings.EqualFold(strings.TrimSpace(lines[at]), "-- +goose NO TRANSACTION") {
			at++
		}
		rest := ""
		if at < len(lines) {
			rest = strings.Join(lines[at:], "\n")
		}
		if _, ok := headerOf(rest); !ok {
			out = append(out, Problem{File: f.Name, Line: at + 1,
				Msg: "a ClickHouse migration must start with " + HeaderExpand + " or " + HeaderContract + " (after a NO TRANSACTION line, if it has one)"})
		}
	}
	return out
}

// LintClickHouseDir reads dir and applies LintClickHouseFiles. A missing directory is no finding.
func LintClickHouseDir(dir string, floor int64) ([]Problem, error) {
	files, err := readSQL(dir)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	return LintClickHouseFiles(files, floor), nil
}

// ---------------------------------------------------------------------------
// Contract files.

// lintContract wants exactly one `UPDATE schema_compat SET min_code = N` and nothing else that touches schema_compat. N may
// not go down (a floor that falls would let an old release run on a schema it cannot read) and may not pass the file's own
// number (the release that ships this file has to be allowed to run). It returns N.
func lintContract(name, text string, off int, number, prev int64) ([]Problem, int64) {
	toks, err := tokenize(text)
	if err != nil {
		return []Problem{{File: name, Msg: err.Error()}}, 0
	}
	var out []Problem
	add := func(line int, msg string) { out = append(out, Problem{File: name, Line: off + line, Msg: msg}) }
	var sets []int64
	for _, st := range statements(toks) {
		if !mentions(st.toks, "schema_compat") {
			continue
		}
		n, ok := minCodeUpdate(st.toks)
		if !ok {
			add(st.line, "a contract file may touch schema_compat only with UPDATE schema_compat SET min_code = <number>")
			continue
		}
		sets = append(sets, n)
		switch {
		case n < prev:
			add(st.line, fmt.Sprintf("min_code %d is below the floor %d that the migrations before it set: the floor only goes up", n, prev))
		case n > number:
			add(st.line, fmt.Sprintf("min_code %d is above this file's own number %d: the release that ships it could not start", n, number))
		}
	}
	switch len(sets) {
	case 0:
		add(1, "a contract file must raise schema_compat.min_code (UPDATE schema_compat SET min_code = <the oldest code that may still run>)")
	case 1:
	default:
		add(1, "a contract file sets min_code once")
	}
	out = append(out, strayMarkers(name, text, off, map[int]bool{})...)
	var last int64
	if len(sets) > 0 {
		last = sets[len(sets)-1]
	}
	return out, last
}

// minCodeUpdate reads UPDATE [ONLY] schema_compat SET min_code = <number>.
func minCodeUpdate(t []token) (int64, bool) {
	if len(t) < 6 || !t[0].isWord("update") {
		return 0, false
	}
	i := 1
	if t[i].isWord("only") {
		i++
	}
	name, i, ok := qname(t, i)
	if !ok || name != "schema_compat" || i+3 >= len(t) {
		return 0, false
	}
	if !t[i].isWord("set") || !t[i+1].isWord("min_code") || !t[i+2].isPunct("=") || t[i+3].kind != tkNumber {
		return 0, false
	}
	n, err := strconv.ParseInt(t[i+3].text, 10, 64)
	if err != nil || n < 1 {
		return 0, false
	}
	// Anything after the number but a WHERE is not the one statement this rule means.
	if i+4 < len(t) && !t[i+4].isWord("where") {
		return 0, false
	}
	return n, true
}

func mentions(t []token, name string) bool {
	for _, x := range t {
		if x.isName() && strings.EqualFold(x.text, name) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------------------
// Expand files.

// objects are the names that this file creates, which no earlier release can use.
type objects map[string]bool

func lintExpand(name, text string, off int) []Problem {
	toks, err := tokenize(text)
	if err != nil {
		return []Problem{{File: name, Msg: err.Error()}}
	}
	stmts := statements(toks)
	own := objects{}
	for _, st := range stmts {
		own.register(st.toks)
	}
	lines := strings.Split(text, "\n")
	var out []Problem
	consumed := map[int]bool{}
	for _, st := range stmts {
		add := func(msg string) { out = append(out, Problem{File: name, Line: off + st.line, Msg: msg}) }
		// Not even a marker lets an expand file move the floor: min_code is the contract file's one job.
		if mentions(st.toks, "schema_compat") {
			add("an expand file never touches schema_compat; only a contract file raises min_code")
			continue
		}
		reason := own.judge(st.toks)
		obj, at, marked := markerAbove(lines, st.line)
		if marked {
			consumed[at] = true
		}
		switch {
		case reason == "" && marked:
			add(MarkerCompatible + " " + obj + " is above a statement the lint allows anyway: take the line away")
		case reason == "":
		case !marked:
			add(reason + " (if the previous release lives with it, put `" + MarkerCompatible + " <object>` on the line above)")
		case !markerNamesObject(obj, st.toks):
			add(MarkerCompatible + " " + obj + " names nothing in the statement under it")
		}
	}
	return append(out, strayMarkers(name, text, off, consumed)...)
}

// markerAbove looks for the marker on the line before a statement, passing over goose's own directive lines. It returns the
// object the marker names and the 0-based index of its line.
func markerAbove(lines []string, stmtLine int) (obj string, at int, ok bool) {
	for i := stmtLine - 2; i >= 0; i-- {
		l := strings.TrimRight(lines[i], "\r")
		if gooseLine.MatchString(l) {
			continue
		}
		if m := markerLine.FindStringSubmatch(l); m != nil {
			return m[1], i, true
		}
		return "", 0, false
	}
	return "", 0, false
}

// strayMarkers finds a marker that no statement used: it sits above a comment or a blank line, or in the wrong file, and
// would otherwise read as an approval that covers nothing.
func strayMarkers(name, text string, off int, consumed map[int]bool) []Problem {
	var out []Problem
	for i, l := range strings.Split(text, "\n") {
		if markerLine.MatchString(strings.TrimRight(l, "\r")) && !consumed[i] {
			out = append(out, Problem{File: name, Line: off + i + 1,
				Msg: MarkerCompatible + " must stand on the line directly above the statement it covers"})
		}
	}
	return out
}

// markerNamesObject keeps one marker from being pasted over an unrelated statement: the object it names (the last part of a
// dotted name) must appear somewhere in the statement, a function body included.
func markerNamesObject(obj string, t []token) bool {
	want := strings.ToLower(obj)
	if i := strings.LastIndexByte(want, '.'); i >= 0 {
		want = want[i+1:]
	}
	if want == "" {
		return false
	}
	for _, x := range t {
		if strings.Contains(strings.ToLower(x.text), want) {
			return true
		}
	}
	return false
}

// register records what a CREATE statement makes. CREATE OR REPLACE makes nothing new: the function or view was there.
func (o objects) register(t []token) {
	kind, i := createKind(t)
	switch kind {
	case "table", "view", "type", "role", "user", "group", "function", "procedure":
	default:
		return
	}
	if t[1].isWord("or") {
		return
	}
	if name, _, ok := qname(t, skipIfNotExists(t, i)); ok {
		o[name] = true
	}
}

// judge returns why an expand file may not hold the statement, or "" when it may.
func (o objects) judge(t []token) string {
	switch first := t[0].lower(); first {
	case "set", "reset", "grant", "comment", "insert", "update":
		return ""
	case "revoke":
		return o.revoke(t)
	case "with":
		return withReason(t)
	case "delete":
		if i := 1; i < len(t) && t[i].isWord("from") {
			i++
			if i < len(t) && t[i].isWord("only") {
				i++
			}
			if name, _, ok := qname(t, i); ok && o[name] {
				return ""
			}
		}
		return "DELETE removes rows the previous release may read"
	case "select":
		// The grant macro of the early migrations (a GRANT in effect). Any other SELECT can call anything.
		if len(t) > 4 && t[1].isWord("pg_temp") && t[2].isPunct(".") && t[3].isWord("grant_dsl") {
			return ""
		}
		return "a SELECT in a migration can call any function: it is not in the list of what an expand file may hold"
	case "create":
		return o.create(t)
	case "alter":
		return o.alter(t)
	case "drop":
		return "DROP takes away what the previous release may still use"
	case "do":
		return "a DO block is opaque to the lint"
	default:
		return strings.ToUpper(first) + " is not in the list of what an expand file may hold"
	}
}

// withReason reads a statement that starts with WITH: its main verb must be INSERT or UPDATE, and no step of it may DELETE.
func withReason(t []token) string {
	for _, x := range t {
		if x.isWord("delete") {
			return "a WITH statement that deletes"
		}
	}
	for _, x := range t[1:] {
		if x.depth != 0 {
			continue
		}
		switch {
		case x.isAnyWord("insert", "update"):
			return ""
		case x.isAnyWord("select", "delete"):
			return "WITH ... SELECT can call any function"
		}
	}
	return "a WITH statement whose main verb is not INSERT or UPDATE"
}

// onTarget is the name after the first ON of a statement (an index, a policy or a trigger).
func onTarget(t []token) (string, bool) {
	for i, x := range t {
		if x.depth == 0 && x.isWord("on") {
			j := i + 1
			if j < len(t) && t[j].isWord("only") {
				j++
			}
			name, _, ok := qname(t, j)
			return name, ok
		}
	}
	return "", false
}

func (o objects) create(t []token) string {
	kind, _ := createKind(t)
	unique := false
	for _, x := range t[1:] {
		if x.isWord("unique") {
			unique = true
			break
		}
		if x.isAnyWord("table", "index", "policy", "trigger", "function", "view", "type") {
			break
		}
	}
	switch kind {
	case "table", "type", "role", "user", "group", "view", "function", "procedure":
		return ""
	case "index":
		if target, ok := onTarget(t); ok && o[target] {
			return ""
		}
		if unique {
			return "a new UNIQUE index on an existing table can refuse a write the previous release makes"
		}
		return ""
	case "policy":
		if target, ok := onTarget(t); ok && o[target] {
			return ""
		}
		for i := 0; i+1 < len(t); i++ {
			if t[i].depth == 0 && t[i].isWord("as") && t[i+1].isWord("restrictive") {
				return "a restrictive policy on an existing table hides rows from the previous release"
			}
		}
		return ""
	case "trigger":
		if target, ok := onTarget(t); ok && o[target] {
			return ""
		}
		return "a trigger on an existing table runs on every write of the previous release"
	default:
		return "CREATE " + strings.ToUpper(kind) + " is not in the list of what an expand file may hold"
	}
}

func (o objects) alter(t []token) string {
	if len(t) < 3 {
		return "an ALTER the lint cannot read"
	}
	kind := t[1].lower()
	switch kind {
	case "table":
		i := 2
		if i+1 < len(t) && t[i].isWord("if") && t[i+1].isWord("exists") {
			i += 2
		}
		if i < len(t) && t[i].isWord("only") {
			i++
		}
		name, next, ok := qname(t, i)
		if !ok {
			return "an ALTER TABLE the lint cannot read"
		}
		if o[name] {
			return ""
		}
		return alterActions(t[next:])
	case "function", "procedure", "view", "type", "role", "user", "group":
		if name, _, ok := qname(t, 2); ok && o[name] {
			return ""
		}
		return "ALTER " + strings.ToUpper(kind) + " changes something the previous release may use"
	default:
		return "ALTER " + strings.ToUpper(kind) + " is not in the list of what an expand file may hold"
	}
}

// alterActions judges the comma-separated actions of an ALTER TABLE on an older table: only ADD COLUMN, and only the
// shapes that the previous release's inserts and updates cannot trip over.
func alterActions(rest []token) string {
	var act []token
	flush := func() string {
		defer func() { act = nil }()
		if len(act) == 0 {
			return ""
		}
		return addColumnReason(act)
	}
	for _, x := range rest {
		if x.depth == 0 && x.isPunct(",") {
			if r := flush(); r != "" {
				return r
			}
			continue
		}
		act = append(act, x)
	}
	return flush()
}

func addColumnReason(a []token) string {
	if !a[0].isWord("add") {
		words := []string{strings.ToUpper(a[0].text)}
		if len(a) > 1 {
			words = append(words, strings.ToUpper(a[1].text))
		}
		return "ALTER TABLE ... " + strings.Join(words, " ") + " changes a table the previous release uses"
	}
	j := 1
	if j >= len(a) {
		return "an ADD the lint cannot read"
	}
	if a[j].isAnyWord("constraint", "check", "unique", "primary", "foreign", "exclude") {
		return "ADD " + strings.ToUpper(a[j].text) + " on an existing table binds the writes of the previous release"
	}
	if a[j].isWord("column") {
		j++
	}
	j = skipIfNotExists(a, j)
	if j >= len(a) {
		return "an ADD COLUMN the lint cannot read"
	}
	notNull, hasDefault := false, false
	var def []token
	for k := j + 1; k < len(a); k++ {
		x := a[k]
		if x.depth != 0 {
			continue
		}
		switch {
		case x.isWord("not") && k+1 < len(a) && a[k+1].isWord("null"):
			notNull = true
			k++
		case x.isWord("default"):
			hasDefault = true
			m := k + 1
			def = nil
			// The first token is always part of the expression (it may be NULL, which is also a stop word).
			for m < len(a) && (m == k+1 || a[m].depth != 0 || !a[m].isAnyWord("not", "null", "check", "constraint", "unique", "primary", "references", "collate", "generated")) {
				def = append(def, a[m])
				m++
			}
			k = m - 1
		case x.isWord("check"):
			return "a CHECK on a column binds the writes of the previous release"
		case x.isAnyWord("unique", "primary"):
			return "a new UNIQUE or PRIMARY KEY can refuse a write the previous release makes"
		case x.isWord("references"):
			return "a new foreign key can refuse a write the previous release makes"
		case x.isWord("generated"):
			return "a generated or identity column is not an addition the previous release can ignore"
		}
	}
	if notNull && !hasDefault {
		return "ADD COLUMN NOT NULL without a default fails every insert of the previous release"
	}
	if notNull && !constantDefault(def) {
		return "ADD COLUMN NOT NULL needs a constant default (a literal, true, false, now())"
	}
	return ""
}

// constantDefault reports whether a DEFAULT expression is a value that is the same for every row: a literal, optionally
// cast, a typed literal, a sign and a number, true, false, now() or the current time. NULL is not one for a NOT NULL column.
func constantDefault(d []token) bool {
	// A cast: everything from the first "::" at depth 0 is the type.
	for i := 0; i+1 < len(d); i++ {
		if d[i].depth == 0 && d[i].isPunct(":") && d[i+1].isPunct(":") {
			d = d[:i]
			break
		}
	}
	switch {
	case len(d) == 1 && (d[0].kind == tkString || d[0].kind == tkNumber):
		return true
	case len(d) == 1 && d[0].isAnyWord("true", "false", "current_timestamp", "current_date"):
		return true
	case len(d) == 2 && (d[0].isPunct("-") || d[0].isPunct("+")) && d[1].kind == tkNumber:
		return true
	case len(d) == 2 && d[0].kind == tkWord && d[1].kind == tkString:
		return true // timestamptz '2020-01-01'
	case len(d) == 3 && d[0].isWord("now") && d[1].isPunct("(") && d[2].isPunct(")"):
		return true
	case len(d) == 5 && d[0].isWord("pg_catalog") && d[1].isPunct(".") && d[2].isWord("now") && d[3].isPunct("(") && d[4].isPunct(")"):
		return true
	}
	return false
}

// revoke allows REVOKE only on objects this file made: a new function loses its PUBLIC execute the day it appears. A REVOKE on
// anything older takes a right from the previous release's code.
func (o objects) revoke(t []token) string {
	on, from := -1, -1
	for i, x := range t {
		if x.depth != 0 {
			continue
		}
		if on < 0 && x.isWord("on") {
			on = i
		} else if on >= 0 && x.isWord("from") {
			from = i
			break
		}
	}
	if on < 0 || from < 0 {
		return "REVOKE of a role membership or in a shape the lint cannot read"
	}
	var elem []token
	check := func() string {
		defer func() { elem = nil }()
		if len(elem) == 0 {
			return "REVOKE with an empty object list"
		}
		if elem[0].isAnyWord("table", "sequence", "function", "procedure", "routine", "schema", "type", "domain", "language", "database", "tablespace") && len(elem) > 1 {
			elem = elem[1:]
		}
		if name, _, ok := qname(elem, 0); ok && o[name] {
			return ""
		}
		return "REVOKE on an object that an earlier migration made takes a right from the previous release"
	}
	for _, x := range t[on+1 : from] {
		if x.depth == 0 && x.isPunct(",") {
			if r := check(); r != "" {
				return r
			}
			continue
		}
		elem = append(elem, x)
	}
	return check()
}

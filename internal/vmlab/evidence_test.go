package vmlab

import (
	"maps"
	"math"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
)

// The evidence of the further scenarios, one shape for all of them (p6-ops 11.6.1). The script writes what it did and what it
// read; the judge does all the arithmetic, from one table of clauses that each judge file holds.
//
//	fault/marks.tsv          case, run, mark, time
//	fault/facts.tsv          case, run, fact, value, time
//	fault/series/CASE.tsv    time, client, protocol, server, question, outcome, answer, new connection (0 or 1)
//
// A mark is an act of the script (kill, cut, restore), written after the act took effect (scripts/vmlab/lib.sh ev_mark). A fact
// is one reading (ev_fact); a reading that failed is the word `unread`. A series is one row for each question a client asked.
// `question` is the word for what was asked (a blocked name of an Endpoint, an allowed one, ...), without which no row could be
// told right from wrong. Times are Unix seconds with a fraction, on the host's clock or on a clock whose offset the run records.
const (
	fileMarks = "fault/marks.tsv"
	fileFacts = "fault/facts.tsv"
	dirSeries = "fault/series/"

	unread = "unread"
	// wrongOutcome is no outcome a client writes; the self-test writes it for a wrong answer, so no clause may want it.
	wrongOutcome = "WRONG"
	// maxClockOffset is how far a machine that took part in a case may be from the host: a bound measured across two clocks
	// that differ by more says nothing.
	maxClockOffset = 500 * time.Millisecond
)

func seriesFile(c string) string { return dirSeries + c + ".tsv" }

type clauseKind int

const (
	// elapsed: the mark To follows the mark From by at least Min and at most Max.
	elapsed clauseKind = iota + 1
	// reaches: the fact reads Want for the first time after From at least Min and at most Max after it.
	reaches
	// changes: the fact reads another value than before From at most Max after it (a new process id, a new boot id).
	changes
	// holds: every reading of the fact between From and To is Want, with no silence longer than Gap.
	holds
	// recovers: the questions asked between From and To get their right answers again at most Max after From, and keep
	// them: the first right answer after the last wrong one is inside the bound, and not before Min.
	recovers
	// always: every question asked between From and To is right.
	always
	// moves: a client that may change servers. Its first right answer from the server On comes at least Min and at most Max
	// after From, and every answer from then on until To is right and from On. What came before is not judged here.
	moves
	// latches: every answer between From and To is right, and once a NOERROR answer is On no later NOERROR answer is another:
	// a move that is made is never taken back. Nothing has to move.
	latches
)

// ask picks the rows of a series a clause is about; an empty field picks every value.
type ask struct{ Client, Proto, Server, Question string }

// reply is one right answer to a question; an empty Answer accepts any.
type reply struct{ Outcome, Answer string }

// clause is one thing a case must show.
type clause struct {
	Name     string
	Spec     string // the sentence of the spec the bound comes from
	Kind     clauseKind
	From, To string // marks of the same case and run
	Fact     string
	Want     string
	Ask      ask
	Right    []reply
	On       string // the server of moves, or the answer of latches
	Min, Max time.Duration
	Gap      time.Duration // the longest silence: between two questions of one stream, or two readings of one fact
}

// evidenceCase is one fault case of a scenario with everything it must show.
type evidenceCase struct {
	Name string
	Runs int // how many runs are wanted; a further run that was made is judged as well
	// Machines are those whose clock offset each run records, as the fact offset_ROLE, and whose times are compared as they are,
	// so they have to be in step with the host. OwnClock is the case that sets a clock itself, and is the only one that may name
	// none.
	Machines []string
	OwnClock bool
	// Stamps names the marks that a machine stamped with its own clock, and that machine. The judge puts each on the host's clock
	// by the machine's offset read next to the mark (onHostClock), so how far that machine is from the host is no error of the
	// case. A node has no time source while the panel is off and runs off by its drift file (p4-nodes 7.1).
	Stamps  map[string]string
	Clauses []clause
}

var reCaseName = regexp.MustCompile(`^[a-z][a-z0-9-]*$`)

// checkCases holds a clause table to what judgeClause needs: a clause with a field left out would pass whatever the lab did.
func checkCases(cases []evidenceCase) []string {
	var p problems
	names := map[string]bool{}
	for _, c := range cases {
		if !reCaseName.MatchString(c.Name) || names[c.Name] {
			p.add("table", "the case name %q is not a word of its own", c.Name)
		}
		names[c.Name] = true
		if c.Runs < 1 {
			p.add("table", "%s wants no run", c.Name)
		}
		if len(c.Machines) == 0 && !c.OwnClock {
			p.add("table", "%s names no machine whose clock offset it records", c.Name)
		}
		for mark, role := range c.Stamps {
			if role == "" || !slices.ContainsFunc(c.Clauses, func(cl clause) bool { return cl.From == mark || cl.To == mark }) {
				p.add("table", "%s: the stamp of %q names no machine, or no clause counts from that mark", c.Name, mark)
			}
		}
		if len(c.Clauses) == 0 {
			p.add("table", "%s has no clause", c.Name)
		}
		seen := map[string]bool{}
		for _, cl := range c.Clauses {
			at := c.Name + "/" + cl.Name
			if cl.Name == "" || seen[cl.Name] {
				p.add("table", "%s: a clause has no name of its own", at)
			}
			seen[cl.Name] = true
			if cl.Spec == "" || cl.From == "" {
				p.add("table", "%s: the sentence of the spec or the mark it counts from is missing", at)
			}
			if cl.Min < 0 || (cl.Max > 0 && cl.Min > cl.Max) {
				p.add("table", "%s: Min and Max do not make a range", at)
			}
			series := func() {
				if cl.To == "" || cl.Gap <= 0 || len(cl.Right) == 0 {
					p.add("table", "%s: a clause on a series needs To, Gap and Right", at)
				}
				for _, r := range cl.Right {
					if r.Outcome == "" || r.Outcome == unread || r.Outcome == wrongOutcome {
						p.add("table", "%s: %q cannot be a right outcome", at, r.Outcome)
					}
				}
			}
			switch cl.Kind {
			case elapsed:
				if cl.To == "" || cl.Max <= 0 {
					p.add("table", "%s: elapsed needs To and Max", at)
				}
			case reaches:
				if cl.Fact == "" || cl.Want == "" || cl.Want == unread || cl.Max <= 0 {
					p.add("table", "%s: reaches needs Fact, Want and Max", at)
				}
			case changes:
				if cl.Fact == "" || cl.Max <= 0 {
					p.add("table", "%s: changes needs Fact and Max", at)
				}
			case holds:
				if cl.Fact == "" || cl.Want == "" || cl.Want == unread || cl.To == "" || cl.Gap <= 0 {
					p.add("table", "%s: holds needs Fact, Want, To and Gap", at)
				}
			case recovers:
				series()
				if cl.Max <= 0 {
					p.add("table", "%s: recovers needs Max", at)
				}
			case always:
				series()
			case moves:
				series()
				// A stream is one client, one protocol and one question: the server is what moves, so it cannot pick the rows.
				if cl.Max <= 0 || cl.On == "" || cl.Ask.Server != "" {
					p.add("table", "%s: moves needs Max and On, and no server in Ask", at)
				}
			case latches:
				series()
				if cl.On == "" || !slices.ContainsFunc(cl.Right, func(r reply) bool { return r.Answer == cl.On }) {
					p.add("table", "%s: latches needs On, an answer of Right", at)
				}
			default:
				p.add("table", "%s: an unknown kind of clause", at)
			}
		}
	}
	return p
}

// evidenceFiles are the files the clause table reads, so that they are required of the run like any other.
func evidenceFiles(cases []evidenceCase) []requiredFile {
	var out []requiredFile
	marks, facts := false, false
	for _, c := range cases {
		marks = true
		facts = facts || len(c.Machines) > 0 || len(c.Stamps) > 0
		series := false
		for _, cl := range c.Clauses {
			switch cl.Kind {
			case reaches, changes, holds:
				facts = true
			case recovers, always, moves, latches:
				series = true
			}
		}
		if series {
			// The client tool writes the series, under a name the step file builds from the case.
			out = append(out, requiredFile{Path: seriesFile(c.Name), Written: dirSeries})
		}
	}
	if marks {
		out = append(out, requiredFile{Path: fileMarks})
	}
	if facts {
		out = append(out, requiredFile{Path: fileFacts})
	}
	return out
}

type evidenceKey struct {
	Case string
	Run  int
}

type reading struct {
	Value string
	At    float64
}

type question struct {
	At                                           float64
	Client, Proto, Server, Name, Outcome, Answer string
}

func parseTime(s string) (float64, bool) {
	v, err := strconv.ParseFloat(s, 64)
	return v, err == nil && v >= 0 && !math.IsInf(v, 0)
}

func parseMarks(text string) (map[evidenceKey]map[string]float64, []string) {
	out := map[evidenceKey]map[string]float64{}
	var p problems
	for _, r := range tsvRows(text) {
		if len(r) != 4 {
			p.add("evidence", "a row of the marks has %d fields, want 4", len(r))
			continue
		}
		run, err := strconv.Atoi(r[1])
		at, ok := parseTime(r[3])
		if err != nil || run < 1 || !ok {
			p.add("evidence", "a mark of %s has a run or a time that is no number", r[0])
			continue
		}
		k := evidenceKey{r[0], run}
		if out[k] == nil {
			out[k] = map[string]float64{}
		}
		if _, dup := out[k][r[2]]; dup {
			p.add("evidence", "%s run %d: the mark %s was made twice", r[0], run, r[2])
		}
		out[k][r[2]] = at
	}
	return out, p
}

func parseFacts(text string) (map[evidenceKey]map[string][]reading, []string) {
	out := map[evidenceKey]map[string][]reading{}
	var p problems
	for _, r := range tsvRows(text) {
		if len(r) != 5 {
			p.add("evidence", "a row of the facts has %d fields, want 5", len(r))
			continue
		}
		run, err := strconv.Atoi(r[1])
		at, ok := parseTime(r[4])
		if err != nil || run < 1 || !ok {
			p.add("evidence", "a fact of %s has a run or a time that is no number", r[0])
			continue
		}
		k := evidenceKey{r[0], run}
		if out[k] == nil {
			out[k] = map[string][]reading{}
		}
		out[k][r[2]] = append(out[k][r[2]], reading{Value: r[3], At: at})
	}
	for _, facts := range out {
		for _, rs := range facts {
			sort.SliceStable(rs, func(i, j int) bool { return rs[i].At < rs[j].At })
		}
	}
	return out, p
}

func parseSeries(c, text string) ([]question, []string) {
	var out []question
	var p problems
	for _, r := range tsvRows(text) {
		if len(r) != 8 {
			p.add("evidence", "a row of the series of %s has %d fields, want 8", c, len(r))
			continue
		}
		at, ok := parseTime(r[0])
		if !ok || (r[7] != "0" && r[7] != "1") {
			p.add("evidence", "a row of the series of %s has a time or a new-connection flag that cannot be read", c)
			continue
		}
		out = append(out, question{At: at, Client: r[1], Proto: r[2], Server: r[3], Name: r[4], Outcome: r[5], Answer: r[6]})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At < out[j].At })
	return out, p
}

// judgeEvidence asks every clause of every run of every case. read gives the text of a file of the log directory.
func judgeEvidence(read func(string) string, cases []evidenceCase) []string {
	var p problems
	marks, mp := parseMarks(read(fileMarks))
	p = append(p, mp...)
	facts := map[evidenceKey]map[string][]reading{}
	if slices.ContainsFunc(evidenceFiles(cases), func(f requiredFile) bool { return f.Path == fileFacts }) {
		var fp []string
		facts, fp = parseFacts(read(fileFacts))
		p = append(p, fp...)
	}

	runs := map[string]int{}
	for _, c := range cases {
		runs[c.Name] = c.Runs
	}
	// Evidence for a case nobody judges is a misspelt word in a step file, and its own case then looks as if it never ran.
	note := func(k evidenceKey) {
		n, known := runs[k.Case]
		if !known {
			p.add("evidence", "there is evidence of the case %q, which the table of this scenario does not have", k.Case)
			runs[k.Case] = 0
			return
		}
		if n > 0 {
			runs[k.Case] = max(n, k.Run)
		}
	}
	for k := range marks {
		note(k)
	}
	for k := range facts {
		note(k)
	}

	for _, c := range cases {
		var series []question
		if slices.ContainsFunc(c.Clauses, func(cl clause) bool { return cl.onSeries() }) {
			var sp []string
			series, sp = parseSeries(c.Name, read(seriesFile(c.Name)))
			p = append(p, sp...)
		}
		for run := 1; run <= runs[c.Name]; run++ {
			k := evidenceKey{c.Name, run}
			where := c.Name + " run " + strconv.Itoa(run)
			ms, sp := onHostClock(where, c, marks[k], facts[k])
			p = append(p, sp...)
			p = append(p, judgeOffsets(where, c, facts[k])...)
			for _, cl := range c.Clauses {
				p = append(p, judgeClause(where, cl, ms, facts[k], series)...)
			}
		}
	}
	return p
}

// stampWindow is how far from a mark the reading of the offset that translates it may lie. A machine with no time source ran off
// by up to 1 % in the lab, so within a minute the translation stays well under a second, and the bounds counted from such a mark
// are of 30 s and more.
const stampWindow = 60 * time.Second

// onHostClock gives the marks of one run on the host's clock: each mark of Stamps less the offset (machine less host) of the
// machine that stamped it, by the reading closest to it. With none close enough, or one that failed, the run is red.
func onHostClock(where string, c evidenceCase, marks map[string]float64, facts map[string][]reading) (map[string]float64, []string) {
	var p problems
	out := maps.Clone(marks)
	for _, mark := range slices.Sorted(maps.Keys(c.Stamps)) {
		stamped, made := marks[mark]
		if !made {
			continue // the clause that counts from it says so
		}
		role, value, nearest := c.Stamps[mark], unread, math.Inf(1)
		for _, r := range facts["offset_"+role] {
			v, err := strconv.ParseFloat(r.Value, 64)
			if err != nil {
				v = 0
			}
			// The reading is stamped by the host, the mark by the machine: they are compared after the translation.
			if d := math.Abs(r.At - (stamped - v)); d < nearest {
				value, nearest = r.Value, d
			}
		}
		v, err := strconv.ParseFloat(value, 64)
		if nearest > stampWindow.Seconds() || err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			p.add("evidence", "%s: the mark %s was stamped by the clock of %s, and no offset of it was read within %v of the mark", where, mark, role, stampWindow)
			continue
		}
		out[mark] = stamped - v
	}
	return out, p
}

func judgeOffsets(where string, c evidenceCase, facts map[string][]reading) []string {
	var p problems
	if c.OwnClock {
		return nil
	}
	for _, m := range c.Machines {
		rs := facts["offset_"+m]
		if len(rs) == 0 {
			p.add("evidence", "%s: the clock offset of %s was not recorded", where, m)
		}
		for _, r := range rs {
			v, err := strconv.ParseFloat(r.Value, 64)
			if err != nil || !(math.Abs(v) <= maxClockOffset.Seconds()) {
				p.add("evidence", "%s: the clock of %s was %q seconds from the host's, the limit is %.1f", where, m, r.Value, maxClockOffset.Seconds())
			}
		}
	}
	return p
}

// judgeClause is the one function that judges a clause of any case.
func judgeClause(where string, cl clause, marks map[string]float64, facts map[string][]reading, series []question) []string {
	var p problems
	fail := func(format string, a ...any) {
		p.add("evidence", where+", "+cl.Name+": "+format+" (%s)", append(a, cl.Spec)...)
	}
	from, ok := marks[cl.From]
	if !ok {
		fail("the mark %s was never made", cl.From)
		return p
	}
	var to float64
	if cl.To != "" {
		if to, ok = marks[cl.To]; !ok {
			fail("the mark %s was never made", cl.To)
			return p
		}
		if to < from {
			fail("the mark %s is before the mark %s", cl.To, cl.From)
			return p
		}
	}
	// within judges a duration counted from From against the range of the clause. A microsecond of slack keeps a value that
	// is exactly on the bound from failing by the rounding of two float times.
	within := func(what string, secs float64) {
		if secs > cl.Max.Seconds()+1e-6 || secs < cl.Min.Seconds()-1e-6 {
			fail("%s %.1f s after %s, want %v to %v", what, secs, cl.From, cl.Min, cl.Max)
		}
	}

	switch cl.Kind {
	case elapsed:
		within("the mark "+cl.To+" came", to-from)
	case reaches:
		for _, r := range facts[cl.Fact] {
			if r.At >= from && r.Value == cl.Want {
				within(cl.Fact+" read "+cl.Want, r.At-from)
				return p
			}
		}
		fail("%s never read %q after %s", cl.Fact, cl.Want, cl.From)
	case changes:
		before := unread
		for _, r := range facts[cl.Fact] {
			if r.At < from {
				before = r.Value
			}
		}
		if before == unread {
			fail("%s was not read before %s, so no later value is known to be a new one", cl.Fact, cl.From)
			return p
		}
		for _, r := range facts[cl.Fact] {
			if r.At >= from && r.Value != before && r.Value != unread {
				within(cl.Fact+" read a new value", r.At-from)
				return p
			}
		}
		fail("%s never changed after %s", cl.Fact, cl.From)
	case holds:
		var times []float64
		wrong := false
		for _, r := range facts[cl.Fact] {
			if r.At < from || r.At > to {
				continue
			}
			times = append(times, r.At)
			if r.Value != cl.Want && !wrong {
				fail("%s read %q %.1f s after %s, want %q all the time", cl.Fact, r.Value, r.At-from, cl.From, cl.Want)
				wrong = true
			}
		}
		if s := silence(times, from, to); s > cl.Gap.Seconds() {
			fail("%s was not read for %.1f s, so nothing says what it was", cl.Fact, s)
		}
	case recovers, always, moves, latches:
		if (cl.Kind == recovers || cl.Kind == moves) && to-from < cl.Max.Seconds() {
			fail("the window ends %.1f s after %s, before the bound of %v could be passed", to-from, cl.From, cl.Max)
		}
		// Each stream is judged alone, or a protocol that never came back would hide behind the ones that did. A stream is
		// one client asking one question over one protocol; the server is no part of it, because a client that fails over asks
		// the next one.
		streams := map[[3]string][]question{}
		for _, q := range series {
			if q.At < from || q.At > to || !cl.Ask.picks(q) {
				continue
			}
			k := [3]string{q.Client, q.Proto, q.Name}
			streams[k] = append(streams[k], q)
		}
		if len(streams) == 0 {
			fail("no question of %+v was asked between %s and %s", cl.Ask, cl.From, cl.To)
		}
		keys := make([][3]string, 0, len(streams))
		for k := range streams {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b [3]string) int { return slices.Compare(a[:], b[:]) })
		for _, k := range keys {
			if why := judgeStream(cl, streams[k], from, to); why != "" {
				fail("%s: %s", strings.Join(k[:], " "), why)
			}
		}
	}
	return p
}

// judgeStream says what is wrong with the questions of one stream, or nothing.
func judgeStream(cl clause, qs []question, from, to float64) string {
	switch cl.Kind {
	case moves:
		return judgeMove(cl, qs, from, to)
	case latches:
		return judgeLatch(cl, qs, from, to)
	}
	times := make([]float64, len(qs))
	// recovered is the first right answer after the last wrong one, or -1 while the newest answer is wrong.
	recovered := -1.0
	for i, q := range qs {
		times[i] = q.At
		// A client that could not ask measured nothing, whenever it was.
		if q.Outcome == unread {
			return "a question could not be asked " + seconds(q.At-from) + " after " + cl.From
		}
		if cl.right(q) {
			if recovered < 0 {
				recovered = q.At
			}
			continue
		}
		if cl.Kind == always {
			return "a wrong answer (" + q.Outcome + " " + q.Answer + ") " + seconds(q.At-from) + " after " + cl.From
		}
		recovered = -1
	}
	if s := silence(times, from, to); s > cl.Gap.Seconds() {
		return "nothing was asked for " + seconds(s)
	}
	if cl.Kind == recovers {
		if recovered < 0 {
			return "the answers never came right"
		}
		if recovered-from > cl.Max.Seconds()+1e-6 {
			return "right again only " + seconds(recovered-from) + " after " + cl.From + ", the limit is " + cl.Max.String()
		}
		if recovered-from < cl.Min.Seconds()-1e-6 {
			return "right already " + seconds(recovered-from) + " after " + cl.From + ", which is not to be before " + cl.Min.String()
		}
	}
	return ""
}

// asked holds the rows of a stream to what every series clause needs: no question that could not be asked, and no silence.
func asked(cl clause, qs []question, from, to float64) string {
	times := make([]float64, len(qs))
	for i, q := range qs {
		times[i] = q.At
		if q.Outcome == unread {
			return "a question could not be asked " + seconds(q.At-from) + " after " + cl.From
		}
	}
	if s := silence(times, from, to); s > cl.Gap.Seconds() {
		return "nothing was asked for " + seconds(s)
	}
	return ""
}

func judgeMove(cl clause, qs []question, from, to float64) string {
	if why := asked(cl, qs, from, to); why != "" {
		return why
	}
	moved := -1.0
	for _, q := range qs {
		right := cl.right(q) && q.Server == cl.On
		switch {
		case moved >= 0 && !right:
			return "after the move an answer " + q.Outcome + " " + q.Answer + " from " + q.Server + ", " + seconds(q.At-from) + " after " + cl.From
		case moved < 0 && right:
			moved = q.At
		}
	}
	if moved < 0 {
		return "never answered right by " + cl.On
	}
	if d := moved - from; d > cl.Max.Seconds()+1e-6 || d < cl.Min.Seconds()-1e-6 {
		return "answered by " + cl.On + " first " + seconds(d) + " after " + cl.From + ", want " + cl.Min.String() + " to " + cl.Max.String()
	}
	return ""
}

func judgeLatch(cl clause, qs []question, from, to float64) string {
	if why := asked(cl, qs, from, to); why != "" {
		return why
	}
	moved := false
	for _, q := range qs {
		if !cl.right(q) {
			return "a wrong answer (" + q.Outcome + " " + q.Answer + ") " + seconds(q.At-from) + " after " + cl.From
		}
		if q.Outcome != "NOERROR" {
			continue
		}
		if q.Answer == cl.On {
			moved = true
		} else if moved {
			return "answered " + q.Answer + " again after it had moved to " + cl.On + ", " + seconds(q.At-from) + " after " + cl.From
		}
	}
	return ""
}

// silence is the longest stretch of [from, to] with none of the times, which are sorted.
func silence(times []float64, from, to float64) float64 {
	worst, prev := 0.0, from
	for _, t := range times {
		worst, prev = max(worst, t-prev), t
	}
	return max(worst, to-prev)
}

func seconds(v float64) string { return strconv.FormatFloat(v, 'f', 1, 64) + " s" }

func (cl clause) onSeries() bool {
	return cl.Kind == recovers || cl.Kind == always || cl.Kind == moves || cl.Kind == latches
}

func (a ask) picks(q question) bool {
	is := func(want, got string) bool { return want == "" || want == got }
	return is(a.Client, q.Client) && is(a.Proto, q.Proto) && is(a.Server, q.Server) && is(a.Question, q.Name)
}

func (cl clause) right(q question) bool {
	for _, r := range cl.Right {
		if q.Outcome == r.Outcome && (r.Answer == "" || q.Answer == r.Answer) {
			return true
		}
	}
	return false
}

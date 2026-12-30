package vmlab

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// Every clause of every scenario's table must be able to fail. These tests make the evidence that satisfies a clause, require
// it to pass, and then break it: the evidence removed, past its bound, unread, one run fewer. They walk the registered tables,
// so a clause a later scenario adds is held to this without a line here, and one that no evidence can satisfy, or that passes
// without evidence, is red by construction.

// sampleCases holds one clause of every kind, so that the walk proves each kind whatever the scenarios register.
func sampleCases() []evidenceCase {
	right := []reply{{Outcome: "NOERROR", Answer: "192.0.2.80"}}
	return []evidenceCase{{
		Name: "sample", Runs: 2, Machines: []string{"node1", "client"},
		Clauses: []clause{
			{Name: "gap-between-marks", Spec: "s1", Kind: elapsed, From: "kill", To: "restore", Min: 10 * time.Second, Max: 20 * time.Second},
			{Name: "table-read", Spec: "s2", Kind: reaches, From: "kill", Fact: "withdrawn", Want: "true", Max: 32 * time.Second},
			{Name: "new-pid", Spec: "s3", Kind: changes, From: "kill", Fact: "pid", Max: 20 * time.Second},
			{Name: "nothing-moves", Spec: "s4", Kind: holds, From: "cut", To: "restore2", Fact: "withdrawn2", Want: "false", Gap: 10 * time.Second},
			{Name: "answers-again", Spec: "s5", Kind: recovers, From: "kill", To: "end", Ask: ask{Proto: "dot"}, Right: right, Max: 75 * time.Second, Gap: 5 * time.Second},
			{Name: "never-wrong", Spec: "s6", Kind: always, From: "cut", To: "restore2", Ask: ask{Client: "held"}, Right: right, Gap: 4 * time.Second},
			{Name: "moved-to-the-other", Spec: "s7", Kind: moves, From: "kill", To: "end", Ask: ask{Proto: "doq"}, Right: right, On: "192.0.2.2", Min: 20 * time.Second, Max: 80 * time.Second, Gap: 5 * time.Second},
			{Name: "never-back", Spec: "s8", Kind: latches, From: "cut", To: "restore2", Ask: ask{Client: "zone"}, Right: append(right, reply{Outcome: "NOERROR", Answer: "192.0.2.81"}), On: "192.0.2.81", Gap: 4 * time.Second},
		},
	}}
}

type brk string

const (
	brkNone    brk = ""
	brkRemoved brk = "the evidence removed"
	brkPast    brk = "past the bound"
	brkUnread  brk = "unread"
	brkShort   brk = "one run fewer"
)

type evidenceFile map[string]*strings.Builder

func (f evidenceFile) add(name, format string, a ...any) {
	if f[name] == nil {
		f[name] = &strings.Builder{}
	}
	fmt.Fprintf(f[name], format+"\n", a...)
}

func (f evidenceFile) read(name string) string {
	if f[name] == nil {
		return ""
	}
	return f[name].String()
}

func at(v float64) string { return strconv.FormatFloat(v, 'f', 3, 64) }

// synthesize adds to f the evidence of a case of one clause, broken in the one way b names.
func synthesize(f evidenceFile, c evidenceCase, b brk) {
	cl := c.Clauses[0]
	// other is an answer of Right that is not On, and switched the moment a satisfying series of a clause with On or a
	// recovery turns from old to new.
	other := reply{}
	for _, r := range cl.Right {
		if r.Answer != cl.On {
			other = r
			break
		}
	}
	switched := cl.Max.Seconds() / 2
	if cl.Min > 0 {
		switched = (cl.Min + cl.Max).Seconds() / 2
	}
	runs := c.Runs
	if b == brkShort {
		runs--
	}
	or := func(v, d string) string {
		if v == "" {
			return d
		}
		return v
	}
	for run := 1; run <= runs; run++ {
		t0 := float64(run) * 100000
		mark := func(name string, t string) { f.add(fileMarks, "%s\t%d\t%s\t%s", c.Name, run, name, t) }
		fact := func(name, value string, off float64) {
			f.add(fileFacts, "%s\t%d\t%s\t%s\t%s", c.Name, run, name, value, at(t0+off))
		}
		roles := slices.Concat(c.Machines, slices.Sorted(maps.Values(c.Stamps)))
		slices.Sort(roles)
		for _, m := range slices.Compact(roles) {
			fact("offset_"+m, "-0.020", -5)
		}
		mark(cl.From, at(t0))
		inside := (cl.Min + cl.Max) / 2
		if b == brkPast {
			inside = cl.Max + time.Second
		}
		switch cl.Kind {
		case elapsed:
			switch b {
			case brkRemoved:
			case brkUnread:
				mark(cl.To, unread)
			default:
				mark(cl.To, at(t0+inside.Seconds()))
			}
		case reaches, changes:
			if b == brkRemoved {
				break
			}
			value := cl.Want
			if cl.Kind == changes {
				value = "2"
				fact(cl.Fact, "1", -1)
			}
			if b == brkUnread {
				value = unread
			}
			fact(cl.Fact, value, inside.Seconds())
		case holds:
			window := 4 * cl.Gap.Seconds()
			mark(cl.To, at(t0+window))
			for i := 0; b != brkRemoved && float64(i)*cl.Gap.Seconds()/2 <= window; i++ {
				value := cl.Want
				if i == 3 && b == brkPast {
					value = "not-" + cl.Want
				}
				if i == 3 && b == brkUnread {
					value = unread
				}
				fact(cl.Fact, value, float64(i)*cl.Gap.Seconds()/2)
			}
		case recovers, always, moves, latches:
			window := (cl.Max + 4*cl.Gap).Seconds()
			mark(cl.To, at(t0+window))
			step := cl.Gap.Seconds() / 2
			if cl.Max > 0 {
				step = min(step, cl.Max.Seconds()/4)
			}
			row := func(off float64, server, outcome, answer string) {
				f.add(seriesFile(c.Name), "%s\t%s\t%s\t%s\t%s\t%s\t%s\t1", at(t0+off), or(cl.Ask.Client, "resolver"), or(cl.Ask.Proto, "doh"),
					server, or(cl.Ask.Question, "e1-blocked"), outcome, answer)
			}
			for i := 0; b != brkRemoved && float64(i)*step <= window; i++ {
				off := float64(i) * step
				outcome, answer, server := cl.Right[0].Outcome, or(cl.Right[0].Answer, "-"), or(cl.Ask.Server, "10.77.0.111")
				switch {
				// A recovering or moving case is wrong for the first part of its bound, which the judge must accept.
				case (cl.Kind == recovers || cl.Kind == moves) && off < switched:
					outcome, answer = wrongOutcome, "-"
				case cl.Kind == moves:
					server = cl.On
				case cl.Kind == latches && off >= window/2:
					answer = cl.On
				case cl.Kind == latches:
					outcome, answer = other.Outcome, other.Answer
				}
				if i == 3 && b == brkUnread {
					outcome, answer = unread, "-"
				}
				if i == 3 && b == brkPast && cl.Kind == always {
					outcome, answer = wrongOutcome, "-"
				}
				row(off, server, outcome, answer)
			}
			switch {
			case b == brkPast && (cl.Kind == recovers || cl.Kind == moves):
				row(cl.Max.Seconds()+1, "10.77.0.111", wrongOutcome, "-")
			case b == brkPast && cl.Kind == latches:
				row(window-1, "10.77.0.111", other.Outcome, other.Answer)
			}
		}
	}
}

// walkClauses gives every clause of a table as a case of its own.
func walkClauses(cases []evidenceCase, do func(evidenceCase)) {
	for _, c := range cases {
		for _, cl := range c.Clauses {
			one := c
			one.Clauses = []clause{cl}
			do(one)
		}
	}
}

func TestEveryClauseFailsWithoutItsEvidence(t *testing.T) {
	tables := map[string][]evidenceCase{"sample": sampleCases()}
	for w, s := range scenarios {
		if len(s.Cases) > 0 {
			tables[w] = s.Cases
		}
	}
	for name, cases := range tables {
		walkClauses(cases, func(c evidenceCase) {
			t.Run(name+"/"+c.Name+"/"+c.Clauses[0].Name, func(t *testing.T) {
				judge := func(b brk) []string {
					f := evidenceFile{}
					synthesize(f, c, b)
					return judgeEvidence(f.read, []evidenceCase{c})
				}
				if p := judge(brkNone); len(p) != 0 {
					t.Fatalf("evidence that satisfies the clause was refused:\n%s", strings.Join(p, "\n"))
				}
				for _, b := range []brk{brkRemoved, brkPast, brkUnread, brkShort} {
					if p := judge(b); len(p) == 0 {
						t.Errorf("the clause passed with %s", b)
					}
				}
			})
		})
	}
}

// The rules of the judge that the walk does not reach, each with the lab it must refuse.
func TestEvidenceJudgeRefusesEachBreak(t *testing.T) {
	right := []reply{{Outcome: "NOERROR", Answer: "a"}}
	c := evidenceCase{Name: "kill", Runs: 1, Machines: []string{"node1"}, Clauses: []clause{
		{Name: "back", Spec: "75 s", Kind: recovers, From: "kill", To: "end", Right: right, Max: 75 * time.Second, Gap: 70 * time.Second},
	}}
	marks := "kill\t1\tkill\t1000\nkill\t1\tend\t1120\n"
	offset := "kill\t1\toffset_node1\t0.1\t999\n"
	row := func(sec int, proto, server, outcome, answer string) string {
		return fmt.Sprintf("%d\tresolver\t%s\t%s\te1\t%s\t%s\t1\n", sec, proto, server, outcome, answer)
	}
	// dot fails over to another server at 1040, doh is never broken.
	good := row(1010, "dot", "primary", "TIMEOUT", "-") + row(1040, "dot", "fallback", "NOERROR", "a") + row(1080, "dot", "fallback", "NOERROR", "a") +
		row(1120, "dot", "fallback", "NOERROR", "a") + row(1010, "doh", "primary", "NOERROR", "a") + row(1045, "doh", "primary", "NOERROR", "a") +
		row(1085, "doh", "primary", "NOERROR", "a") + row(1120, "doh", "primary", "NOERROR", "a")
	edit := func(s, old, neu string) string {
		if !strings.Contains(s, old) {
			t.Fatalf("the test edits %q, which is not there", old)
		}
		return strings.Replace(s, old, neu, 1)
	}
	// The mark `kill` is stamped by node1, which is 1 s behind the host: it reads 999 where the host reads 1000.
	stamped := func(c evidenceCase) evidenceCase {
		c.Machines, c.Stamps = []string{"client"}, map[string]string{"kill": "node1"}
		return c
	}
	nodeMarks := edit(marks, "kill\t1000", "kill\t999")
	nodeOffsets := "kill\t1\toffset_client\t0.0\t999\nkill\t1\toffset_node1\t-1.000\t1000.5\n"
	const noStamp = "the mark kill was stamped by the clock of node1, and no offset of it was read within 1m0s of the mark"
	for _, tc := range []struct {
		name                 string
		marks, facts, series string
		caseOf               func(evidenceCase) evidenceCase
		want                 string // "" means it passes
	}{
		{name: "a failover to another server", marks: marks, facts: offset, series: good},
		{name: "right again exactly on the bound", marks: marks, facts: offset, series: edit(good, "1040\tresolver\tdot", "1075\tresolver\tdot")},
		{name: "right again just past it", marks: marks, facts: offset, series: edit(good, "1040\tresolver\tdot", "1076\tresolver\tdot"), want: "right again only 76.0 s"},
		{name: "one protocol never comes back", marks: marks, facts: offset,
			series: edit(good, "1120\tresolver\tdot\tfallback\te1\tNOERROR\ta", "1120\tresolver\tdot\tfallback\te1\tTIMEOUT\t-"), want: "resolver dot e1: the answers never came right"},
		{name: "the wrong policy answers", marks: marks, facts: offset,
			series: edit(good, "1120\tresolver\tdoh\tprimary\te1\tNOERROR\ta", "1120\tresolver\tdoh\tprimary\te1\tNOERROR\tb"), want: "resolver doh e1"},
		{name: "a client that went silent", marks: marks, facts: offset,
			series: edit(good, "1085\tresolver\tdoh\tprimary\te1\tNOERROR\ta\t1\n", ""), want: "nothing was asked for 75.0 s"},
		{name: "a window that ends before the bound", marks: edit(marks, "end\t1120", "end\t1050"), facts: offset, series: good, want: "before the bound"},
		{name: "a second run nobody wanted, which failed", marks: marks + "kill\t2\tkill\t2000\nkill\t2\tend\t2120\n",
			facts: offset + "kill\t2\toffset_node1\t0.1\t1999\n", series: good, want: "kill run 2"},
		{name: "a skewed clock", marks: marks, facts: edit(offset, "0.1", "0.6"), series: good, want: "clock of node1"},
		{name: "a skew the other way", marks: marks, facts: edit(offset, "0.1", "-0.6"), series: good, want: "clock of node1"},
		{name: "a clock that could not be read", marks: marks, facts: edit(offset, "0.1", unread), series: good, want: "clock of node1"},
		{name: "a clock that is no number", marks: marks, facts: edit(offset, "0.1", "NaN"), series: good, want: "clock of node1"},
		{name: "no clock recorded", marks: marks, series: good, want: "was not recorded"},
		{name: "the case that sets the clock itself", marks: marks, series: good,
			caseOf: func(c evidenceCase) evidenceCase { c.Machines, c.OwnClock = nil, true; return c }},
		{name: "a mark stamped by a node 1 s behind", marks: nodeMarks, facts: nodeOffsets, series: edit(good, "1040\tresolver\tdot", "1075\tresolver\tdot"), caseOf: stamped},
		{name: "the bound counted from the translated mark", marks: nodeMarks, facts: nodeOffsets, series: edit(good, "1040\tresolver\tdot", "1076\tresolver\tdot"), caseOf: stamped,
			want: "right again only 76.0 s"},
		{name: "a far reading does not translate", marks: nodeMarks, facts: nodeOffsets + "kill\t1\toffset_node1\t-40\t1500\n", series: good, caseOf: stamped},
		{name: "no offset near the stamp", marks: nodeMarks, facts: edit(nodeOffsets, "1000.5", "1100"), series: good, caseOf: stamped, want: noStamp},
		{name: "the offset at the stamp failed", marks: nodeMarks, facts: edit(nodeOffsets, "-1.000", unread) + "kill\t1\toffset_node1\t-1.000\t1100\n",
			series: good, caseOf: stamped, want: noStamp},
		{name: "no offset of the stamping machine", marks: nodeMarks, facts: offset, series: good,
			caseOf: func(c evidenceCase) evidenceCase { c.Stamps = map[string]string{"kill": "node2"}; return c }, want: "no offset of it was read"},
		{name: "a mark made twice", marks: marks + "kill\t1\tkill\t1001\n", facts: offset, series: good, want: "made twice"},
		{name: "a case the table does not have", marks: marks + "kil\t1\tkill\t1000\n", facts: offset, series: good, want: `the case "kil"`},
		{name: "a short row of the series", marks: marks, facts: offset, series: good + "1100\tresolver\tdot\n", want: "fields, want 8"},
		{name: "a short row of the facts", marks: marks, facts: offset + "kill\t1\tx\n", series: good, want: "fields, want 5"},
		{name: "a short row of the marks", marks: marks + "kill\t1\tx\n", facts: offset, series: good, want: "fields, want 4"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			one := c
			if tc.caseOf != nil {
				one = tc.caseOf(one)
			}
			files := map[string]string{fileMarks: tc.marks, fileFacts: tc.facts, seriesFile(one.Name): tc.series}
			got := strings.Join(judgeEvidence(func(n string) string { return files[n] }, []evidenceCase{one}), "\n")
			switch {
			case tc.want == "" && got != "":
				t.Fatalf("refused:\n%s", got)
			case tc.want != "" && !strings.Contains(got, tc.want):
				t.Fatalf("the judge did not name %q:\n%s", tc.want, got)
			}
		})
	}
}

// A wrong reading is named once and is still a reading: it opens no silence, and a real silence after it is still named.
// Catches: the scan stopped at the first wrong value, which then reads as a fact not read to the end of the window.
func TestHoldsNamesAWrongReadingAndOnlyARealSilence(t *testing.T) {
	cl := clause{Name: "w", Spec: "s", Kind: holds, From: "kill", To: "end", Fact: "withdrawn", Want: "false", Gap: 30 * time.Second}
	judge := func(rs ...reading) []string {
		return judgeClause("c run 1", cl, map[string]float64{"kill": 100, "end": 180}, map[string][]reading{"withdrawn": rs}, nil)
	}
	p := judge(reading{"true", 101}, reading{"true", 120}, reading{"false", 140}, reading{unread, 160})
	if len(p) != 1 || !strings.Contains(p[0], `read "true" 1.0 s after kill`) {
		t.Errorf("a reading of each 20 s with wrong ones among them: %q", p)
	}
	p = judge(reading{"true", 101}, reading{"false", 120})
	if len(p) != 2 || !strings.Contains(p[1], "was not read for 60.0 s") {
		t.Errorf("a wrong reading and then 60 s of none: %q", p)
	}
}

// A new value is one only against a reading from before the act.
func TestChangesNeedsAReadingFromBefore(t *testing.T) {
	cl := clause{Name: "pid", Spec: "s", Kind: changes, From: "kill", Fact: "pid", Max: 20 * time.Second}
	marks := map[string]float64{"kill": 100}
	judge := func(rs ...reading) string {
		return strings.Join(judgeClause("c run 1", cl, marks, map[string][]reading{"pid": rs}, nil), "\n")
	}
	if got := judge(reading{"7", 99}, reading{unread, 101}, reading{"7", 102}, reading{"9", 110}); got != "" {
		t.Errorf("a new process id was refused: %s", got)
	}
	for name, got := range map[string]string{
		"only read after the act":   judge(reading{"9", 101}),
		"the reading before failed": judge(reading{"7", 90}, reading{unread, 99}, reading{"9", 101}),
		"the same process":          judge(reading{"7", 99}, reading{"7", 119}),
		"too late":                  judge(reading{"7", 99}, reading{"9", 121}),
	} {
		if got == "" {
			t.Errorf("%s passed", name)
		}
	}
}

// A clause with a field left out would pass whatever the lab did, so the table itself is held to its shape.
func TestCheckCasesRefusesAnIncompleteClause(t *testing.T) {
	if p := checkCases(sampleCases()); len(p) != 0 {
		t.Fatalf("the sample table: %s", strings.Join(p, "\n"))
	}
	for name, edit := range map[string]func(*evidenceCase){
		"no name of the case":      func(c *evidenceCase) { c.Name = "A case" },
		"no run":                   func(c *evidenceCase) { c.Runs = 0 },
		"no machine":               func(c *evidenceCase) { c.Machines = nil },
		"no clause":                func(c *evidenceCase) { c.Clauses = nil },
		"a stamp no clause counts": func(c *evidenceCase) { c.Stamps = map[string]string{"dns-strat": "node1"} },
		"a stamp of no machine":    func(c *evidenceCase) { c.Stamps = map[string]string{"kill": ""} },
		"two clauses of one name":  func(c *evidenceCase) { c.Clauses[1].Name = c.Clauses[0].Name },
		"no sentence of the spec":  func(c *evidenceCase) { c.Clauses[0].Spec = "" },
		"no mark to count from":    func(c *evidenceCase) { c.Clauses[1].From = "" },
		"a range upside down":      func(c *evidenceCase) { c.Clauses[0].Min = time.Hour },
		"elapsed with no bound":    func(c *evidenceCase) { c.Clauses[0].Max, c.Clauses[0].Min = 0, 0 },
		"reaches with no want":     func(c *evidenceCase) { c.Clauses[1].Want = "" },
		"reaches wanting unread":   func(c *evidenceCase) { c.Clauses[1].Want = unread },
		"changes with no fact":     func(c *evidenceCase) { c.Clauses[2].Fact = "" },
		"holds with no end":        func(c *evidenceCase) { c.Clauses[3].To = "" },
		"holds with no gap":        func(c *evidenceCase) { c.Clauses[3].Gap = 0 },
		"recovers with no bound":   func(c *evidenceCase) { c.Clauses[4].Max = 0 },
		"always with no answer":    func(c *evidenceCase) { c.Clauses[5].Right = nil },
		"unread as a right answer": func(c *evidenceCase) { c.Clauses[5].Right = []reply{{Outcome: unread}} },
		"no kind":                  func(c *evidenceCase) { c.Clauses[0].Kind = 0 },
	} {
		cases := sampleCases()
		cases[0].Clauses = slices.Clone(cases[0].Clauses)
		edit(&cases[0])
		if len(checkCases(cases)) == 0 {
			t.Errorf("a table with %s passed", name)
		}
	}
}

// The rules of the two clause kinds for a client that changes servers, each with the series it must refuse. Mutations caught:
// a move before its lower bound accepted (a failback that did not wait), a client that went back after moving accepted, the
// right answer of the old server taken for the move, a latch that lets a node return to the old address.
func TestMoveAndLatchRefuseEachBreak(t *testing.T) {
	right := []reply{{Outcome: "NOERROR", Answer: "a"}, {Outcome: "NOERROR", Answer: "b"}, {Outcome: "TIMEOUT"}}
	series := func(rows ...[2]string) []question {
		var out []question
		for i, r := range rows {
			out = append(out, question{At: float64(10 * i), Server: r[0], Outcome: "NOERROR", Answer: r[1]})
			if r[1] == "" {
				out[i].Outcome = "TIMEOUT"
			}
		}
		return out
	}
	move := clause{Kind: moves, From: "kill", On: "new", Right: right[:1], Min: 15 * time.Second, Max: 25 * time.Second, Gap: 11 * time.Second}
	latch := clause{Kind: latches, From: "kill", On: "b", Right: right, Gap: 11 * time.Second}
	back := clause{Kind: recovers, From: "kill", Right: right[1:2], Min: 15 * time.Second, Max: 25 * time.Second, Gap: 11 * time.Second}
	for name, tc := range map[string]struct {
		cl   clause
		qs   []question
		pass bool
	}{
		"moved in time":              {move, series([2]string{"old", "a"}, [2]string{"old", ""}, [2]string{"new", "a"}, [2]string{"new", "a"}), true},
		"moved too early":            {move, series([2]string{"old", ""}, [2]string{"new", "a"}, [2]string{"new", "a"}, [2]string{"new", "a"}), false},
		"moved too late":             {move, series([2]string{"old", "a"}, [2]string{"old", "a"}, [2]string{"old", "a"}, [2]string{"new", "a"}), false},
		"went back":                  {move, series([2]string{"old", ""}, [2]string{"old", ""}, [2]string{"new", "a"}, [2]string{"old", "a"}), false},
		"the old server answers":     {move, series([2]string{"old", "a"}, [2]string{"old", "a"}, [2]string{"old", "a"}, [2]string{"old", "a"}), false},
		"latched":                    {latch, series([2]string{"n", "a"}, [2]string{"n", "b"}, [2]string{"n", ""}, [2]string{"n", "b"}), true},
		"never moved":                {latch, series([2]string{"n", "a"}, [2]string{"n", "a"}, [2]string{"n", "a"}, [2]string{"n", "a"}), true},
		"taken back":                 {latch, series([2]string{"n", "b"}, [2]string{"n", ""}, [2]string{"n", "a"}, [2]string{"n", "a"}), false},
		"another address":            {latch, series([2]string{"n", "c"}, [2]string{"n", "c"}, [2]string{"n", "c"}, [2]string{"n", "c"}), false},
		"failback in its window":     {back, series([2]string{"n", "a"}, [2]string{"n", "a"}, [2]string{"n", "b"}, [2]string{"n", "b"}), true},
		"failback before it was due": {back, series([2]string{"n", "a"}, [2]string{"n", "b"}, [2]string{"n", "b"}, [2]string{"n", "b"}), false},
		"failback that never came":   {back, series([2]string{"n", "a"}, [2]string{"n", "a"}, [2]string{"n", "a"}, [2]string{"n", "a"}), false},
	} {
		if why := judgeStream(tc.cl, tc.qs, 0, 30); (why == "") != tc.pass {
			t.Errorf("%s: %q, want pass %v", name, why, tc.pass)
		}
	}
}

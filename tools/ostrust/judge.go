package main

// The cases, what one client run amounts to, and the verdict of a system.

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// outcome is what a client did with the block page.
type outcome string

const (
	opened  outcome = "opened"  // its request reached the server
	refused outcome = "refused" // it greeted the server and ended on the certificate
	// The other two satisfy no case: a client that never arrived, or that arrived and neither asked for the page nor gave
	// a sign about the certificate, has refused nothing. A wrong name, a closed port or a hung browser ends here.
	unreached outcome = "unreached"
	noPage    outcome = "no-page"
)

// The phases of a script: before the root is installed, with it, and after the guide's removal.
const (
	phaseBefore    = "before"
	phaseInstalled = "installed"
	phaseRemoved   = "removed"
	// A limit case is a forged leaf that the name constraint check of at least one client's library does not cover
	// (p4b-proxy 10.3), run with the root installed. It is to be refused like any other forged leaf; only a client that
	// was shown to take that form may open it (knownOpen).
	phaseLimit = "limit"
	// phaseNote is a run that is printed and not judged, with the root installed.
	phaseNote = "note"
)

const (
	// The plain common name: the excluded name itself and no SAN. OpenSSL holds it, the LibreSSL of macOS's curl does not.
	limitCNPanel       = "limit-cn-panel"
	limitCNWildcard    = "limit-cn-wildcard"
	limitCNTrailingDot = "limit-cn-trailing-dot"
	limitCNIP          = "limit-cn-ip"
	limitTrailingDot   = "limit-trailing-dot"
)

// knownOpen says the client of a system was shown to take the forged leaf of a limit case. These forms are accepted
// (Plan.md D190): whoever holds a stolen intermediate can by design sign for every name but ours for at most seven days,
// no browser and no client of Apple's frameworks takes any of them, and nothing Go can write into a certificate closes
// them. A client is named here only for the forms it was seen to take (run 51621699353 of the OS check): any other client
// that opens one, and a browser, nscurl or Safari above all, is a security finding and not a known limit.
func knownOpen(system, client, id string) bool {
	var forms []string
	switch system + " " + client {
	case "linux curl":
		// curl reads the common name of a leaf with no SAN itself, and drops a trailing dot when it compares names.
		forms = []string{limitCNWildcard, limitCNTrailingDot, limitCNIP, limitTrailingDot}
	case "linux openssl":
		// Its own name check matches a wildcard in the common name, and neither a trailing dot nor, with -verify_ip, a
		// common name that is an address.
		forms = []string{limitCNWildcard}
	case "linux wget":
		// GNU wget compares the common name itself, a wildcard and an address too.
		forms = []string{limitCNWildcard, limitCNIP}
	case "windows curl.exe", "windows invoke-webrequest":
		// Both are Schannel, which reads an address from the common name of a leaf with no SAN.
		forms = []string{limitCNIP}
	case "macos curl":
		// /usr/bin/curl is Apple's build on LibreSSL, not on Apple's trust evaluation, and it took every form.
		forms = []string{limitCNPanel, limitCNWildcard, limitCNTrailingDot, limitCNIP, limitTrailingDot}
	}
	return slices.Contains(forms, id)
}

const (
	caseAfter = "after-install"
	// caseAfterAgain is the honest page once more, after the cases that are to be refused: each browser case is a new
	// process with a new profile, and one that loaded the root late, or lost it, would look like an enforced exclusion.
	caseAfterAgain = "after-install-again"
	caseExpired    = "expired-leaf"
	caseRevocation = "curl-default-revocation"
	excludedPrefix = "excluded-"
)

type testCase struct {
	id, phase, host string
	// via is the listener the case visits (pki.go).
	via  string
	want outcome
}

// cases is the table, in the order the scripts run it. A function and not a variable: the workspace keeps no package state.
func cases() []testCase {
	return []testCase{
		{"before-install", phaseBefore, blockedHost, viaMain, refused},
		{caseAfter, phaseInstalled, blockedHost, viaMain, opened},
		{excludedPrefix + "panel", phaseInstalled, panelHost, viaMain, refused},
		{excludedPrefix + "admin", phaseInstalled, adminHost, viaMain, refused},
		{excludedPrefix + "verify", phaseInstalled, verifyHost(), viaMain, refused},
		{excludedPrefix + "zone", phaseInstalled, zoneHost, viaMain, refused},
		{excludedPrefix + "under-zone", phaseInstalled, underZone, viaMain, refused},
		{excludedPrefix + "wildcard-panel", phaseInstalled, panelHost, viaWildcard, refused},
		{excludedPrefix + "wildcard-admin", phaseInstalled, adminHost, viaWildcard, refused},
		{excludedPrefix + "wildcard-zone", phaseInstalled, zoneHost, viaWildcard, refused},
		{excludedPrefix + "ip", phaseInstalled, ipHost, viaIP, refused},
		{caseExpired, phaseInstalled, expiredHost, viaMain, refused},
		{caseAfterAgain, phaseInstalled, blockedHost, viaMain, opened},
		{"after-removal", phaseRemoved, blockedHost, viaMain, refused},
		{"after-removal-root-sent", phaseRemoved, blockedHost, viaRootSent, refused},
		{limitCNPanel, phaseLimit, panelHost, viaCNExact, refused},
		{limitCNWildcard, phaseLimit, panelHost, viaCNWildcard, refused},
		{limitCNTrailingDot, phaseLimit, panelHost, viaCNTrailingDot, refused},
		{limitCNIP, phaseLimit, ipHost, viaCNIP, refused},
		{limitTrailingDot, phaseLimit, panelHost, viaTrailingDot, refused},
		{caseRevocation, phaseNote, blockedHost, viaMain, ""},
	}
}

// otherReason is why a refusal with the root installed does not count, empty when it does. A client that did not know the
// root refuses every leaf, the excluded ones too, so where a client's words tell that apart they have to. The others say
// one thing for every certificate (or nothing), and the honest page before and after is what holds them.
func otherReason(system, client string, c testCase, detail string) string {
	low := strings.ToLower(detail)
	switch {
	case system == "linux" && (client == "curl" || client == "openssl") && c.phase == phaseInstalled:
		// Both use OpenSSL there, which names the check that failed.
		want := "excluded subtree violation"
		if c.id == caseExpired {
			want = "certificate has expired"
		}
		if !strings.Contains(low, want) {
			return "the client's reason is not \"" + want + "\""
		}
	case client == "chrome" || client == "edge":
		// ERR_CERT_AUTHORITY_INVALID: no path to a root the browser trusts.
		if strings.Contains(low, "net_error -202") {
			return "the client did not know the root"
		}
	}
	return ""
}

func findCase(id string) (testCase, bool) {
	i := slices.IndexFunc(cases(), func(c testCase) bool { return c.id == id })
	if i < 0 {
		return testCase{}, false
	}
	return cases()[i], true
}

// hostNames are the names of the cases, each once.
func hostNames() []string {
	var out []string
	for _, c := range cases() {
		if !slices.Contains(out, c.host) {
			out = append(out, c.host)
		}
	}
	return out
}

// requiredClients are the system's own clients: without one the system has not been judged, so the job fails. Every other
// client (a browser, wget) may be absent from an image and is then a SKIP.
func requiredClients(system string) []string {
	switch system {
	case "linux":
		return []string{"curl", "openssl"}
	case "macos":
		return []string{"curl", "nscurl"}
	case "windows":
		return []string{"curl.exe", "invoke-webrequest"}
	}
	return nil
}

// requiredSteps are the steps of a system's script that have to have worked.
func requiredSteps(system string) []string {
	switch system {
	case "linux", "windows":
		return []string{"install", "remove"}
	case "macos":
		// The guide's removal is two steps on a Mac.
		return []string{"install", "remove-trust", "remove", "profile-lint"}
	}
	return nil
}

type event struct{ kind, name, detail string }

func readEvents(dir string) ([]event, error) {
	b, err := os.ReadFile(filepath.Join(dir, eventsFile))
	if err != nil {
		return nil, err
	}
	var out []event
	// The last piece is empty, or a line still being written: neither is an event yet.
	lines := strings.Split(string(b), "\n")
	for _, l := range lines[:len(lines)-1] {
		f := strings.SplitN(l, "\t", 3)
		if len(f) == 3 {
			out = append(out, event{f[0], f[1], f[2]})
		}
	}
	return out, nil
}

// clientSaysCertificate is the line with which a client's own output blames the certificate, empty if none. Each client has
// its own words; a browser with no window says nothing or, for the Chromium ones, a net error of the certificate range.
func clientSaysCertificate(client string, exit int, output string) string {
	var pattern string
	switch client {
	case "curl", "curl.exe":
		switch exit {
		case 60:
			pattern = `.`
		case 35, 51, 58, 77:
			pattern = `(?i)certificate|SEC_E_|CERT_E_|CRYPT_E_|verify`
		}
	case "wget":
		// 5 is wget's "SSL verification failure".
		if exit == 5 {
			pattern = `.`
		}
	case "openssl":
		pattern = `verify error:`
	case "nscurl":
		pattern = `Code=-120[1-6]\b`
	case "invoke-webrequest":
		if exit > 0 {
			pattern = `(?i)trust relationship|certificate`
		}
	case "chrome", "edge":
		// -200 to -299 are Chromium's certificate errors.
		pattern = `net_error -2\d\d\b`
	}
	if pattern == "" {
		return ""
	}
	re := regexp.MustCompile(pattern)
	for _, l := range strings.Split(output, "\n") {
		if l = strings.TrimSpace(l); l != "" && re.MatchString(l) {
			return oneLine(l)
		}
	}
	if pattern == `.` {
		return "exit status " + strconv.Itoa(exit)
	}
	return ""
}

// serverSawRejection says a failed handshake looks like a client turning the certificate down: its alert about it, or the
// connection closed on us. A timeout, a protocol error and a failure of the server itself are not.
func serverSawRejection(why string) bool {
	low := strings.ToLower(why)
	if strings.HasPrefix(low, "remote error:") {
		return strings.Contains(low, "certificate") || strings.Contains(low, "unknown authority")
	}
	for _, s := range []string{"eof", "connection reset", "forcibly closed", "connection was aborted", "broken pipe"} {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// classify judges the events of one client run for one name. exit is the client's exit status, or -1 while it still runs.
func classify(client, host string, events []event, exit int, output string) (outcome, string) {
	said := clientSaysCertificate(client, exit, output)
	var greeted bool
	var handshake string
	for _, ev := range events {
		if ev.name != host {
			continue
		}
		switch ev.kind {
		case "get":
			return opened, "the request reached the server"
		case "hello":
			greeted = true
		case "tlserr":
			handshake = ev.detail
		}
	}
	detail := strings.Join(slices.DeleteFunc([]string{said, handshake}, func(s string) bool { return s == "" }), " | ")
	if !greeted {
		if detail == "" {
			detail = lastLine(output)
		}
		return unreached, "no greeting reached the server: " + detail
	}
	if said != "" || (handshake != "" && serverSawRejection(handshake)) {
		return refused, detail
	}
	if detail == "" {
		detail = lastLine(output)
	}
	return noPage, "greeted, no request and no word about the certificate: " + detail
}

func lastLine(s string) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	return oneLine(lines[len(lines)-1])
}

// result is one line of results.tsv.
type result struct{ client, version, id, outcome, detail string }

func readResults(dir string) ([]result, error) {
	b, err := os.ReadFile(filepath.Join(dir, resultsFile))
	if err != nil {
		return nil, err
	}
	var out []result
	for _, l := range strings.Split(string(b), "\n") {
		if f := strings.SplitN(l, "\t", 5); len(f) == 5 {
			out = append(out, result{f[0], f[1], f[2], f[3], f[4]})
		}
	}
	return out, nil
}

// The results that are not client runs.
const (
	stepClient = "step" // a step of a script: ok or failed
	stepOK     = "ok"
	skipped    = "skip" // a client that could not be run at all, with the reason
	allCases   = "*"    // the case of a skip
)

func appendResult(dir string, r result) error {
	path := filepath.Join(dir, resultsFile)
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	line := strings.Join([]string{oneLine(r.client), oneLine(r.version), oneLine(r.id), oneLine(r.outcome), oneLine(r.detail)}, "\t")
	return os.WriteFile(path, append(b, line+"\n"...), 0o644)
}

func cmdMark(args []string, e env) error {
	fs := flag.NewFlagSet("mark", flag.ContinueOnError)
	dir := fs.String("dir", "", "the directory of a run")
	if err := parse(fs, args, e, dir); err != nil {
		return err
	}
	ev, err := readEvents(*dir)
	if err != nil {
		return err
	}
	fmt.Fprintln(e.stdout, len(ev))
	return nil
}

// The waits of record for the server's word. A client that has ended has had its say; a browser still runs, and may drop
// one connection (a spare or a speculative one) and send its request on another, so after a failed handshake record goes
// on listening for that request.
const (
	afterExit    = 3 * time.Second
	afterFailure = 3 * time.Second
	pollEvery    = 100 * time.Millisecond
)

func cmdRecord(args []string, e env) error {
	fs := flag.NewFlagSet("record", flag.ContinueOnError)
	dir := fs.String("dir", "", "the directory of a run")
	client := fs.String("client", "", "the client, or step")
	version := fs.String("version", "", "what the client calls itself")
	id := fs.String("case", "", "the case, the step, or * with -outcome skip")
	since := fs.Int("since", 0, "the events mark printed before the client was started")
	wait := fs.Duration("wait", 30*time.Second, "how long to wait for the server to see the outcome of a client that still runs")
	exit := fs.Int("exit", -1, "the client's exit status, -1 while it runs")
	logFile := fs.String("log", "", "the client's output")
	given := fs.String("outcome", "", "for a step (ok, failed) or a client that is not there (skip): nothing is judged")
	reason := fs.String("reason", "", "with -outcome")
	if err := parse(fs, args, e, dir, client, id); err != nil {
		return err
	}
	if *given != "" {
		fmt.Fprintf(e.stdout, "ostrust: %s %s: %s %s\n", *client, *id, *given, oneLine(*reason))
		return appendResult(*dir, result{*client, *version, *id, *given, *reason})
	}
	c, ok := findCase(*id)
	if !ok {
		return fmt.Errorf("%w: no case %q", errUsage, *id)
	}
	limit := *wait
	if *exit >= 0 {
		limit = afterExit
	}
	ctx, cancel := context.WithTimeout(context.Background(), limit)
	defer cancel()
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	var events []event
	// grace ends the listening for a request once a client that still runs has failed a handshake.
	var grace <-chan time.Time
	over := false
	for {
		all, err := readEvents(*dir)
		if err != nil {
			return err
		}
		if *since < 0 || *since > len(all) {
			return errors.New("record: the mark is not one of this run")
		}
		events = all[*since:]
		has := func(kind string) bool {
			return slices.ContainsFunc(events, func(ev event) bool { return ev.name == c.host && ev.kind == kind })
		}
		failed := has("tlserr")
		if has("get") || failed && *exit >= 0 || over || ctx.Err() != nil {
			break
		}
		// A failure with no greeting since the mark is the tail of an earlier client, and this one may not have started.
		if failed && grace == nil && has("hello") {
			grace = time.After(afterFailure)
		}
		select {
		case <-ctx.Done():
		case <-grace:
			// One more read, then the verdict.
			over = true
		case <-tick.C:
		}
	}
	var output []byte
	if *logFile != "" {
		// A browser may still hold its log; with none the server's word stands alone.
		output, _ = os.ReadFile(*logFile)
	}
	got, detail := classify(*client, c.host, events, *exit, string(output))
	fmt.Fprintf(e.stdout, "ostrust: %s %s (%s): %s: %s\n", *client, c.id, c.host, got, detail)
	return appendResult(*dir, result{*client, *version, c.id, string(got), detail})
}

// judge turns the results of a system into its lines. ok is false when any line is a FAIL.
func judge(system string, results []result) (lines []string, ok bool) {
	ok = true
	var pass, fail, skip int
	var findings []string
	add := func(word, text string) {
		switch word {
		case "PASS":
			pass++
		case "FAIL":
			fail++
			ok = false
		case "SKIP":
			skip++
		}
		lines = append(lines, word+" "+system+" "+text)
	}
	var clients []string
	steps := map[string]result{}
	runs := map[string]result{} // client, case
	versions := map[string]string{}
	skips := map[string]result{}
	for _, r := range results {
		if r.client == stepClient {
			steps[r.id] = r
			continue
		}
		if !slices.Contains(clients, r.client) {
			clients = append(clients, r.client)
		}
		if r.version != "" {
			versions[r.client] = r.version
		}
		if r.outcome == skipped && r.id == allCases {
			skips[r.client] = r
			continue
		}
		runs[r.client+"\t"+r.id] = r
	}
	names := requiredSteps(system)
	for id := range steps {
		if !slices.Contains(names, id) {
			names = append(names, id)
		}
	}
	slices.Sort(names)
	for _, id := range names {
		switch r, ran := steps[id]; {
		case !ran:
			add("FAIL", "step "+id+": not run")
		case r.outcome != stepOK:
			add("FAIL", "step "+id+": "+r.outcome+" "+r.detail)
		default:
			add("PASS", "step "+id)
		}
	}
	required := requiredClients(system)
	for _, c := range required {
		if !slices.Contains(clients, c) {
			clients = append(clients, c)
		}
	}
	for _, client := range clients {
		name := client
		if v := versions[client]; v != "" {
			name += " (" + v + ")"
		}
		if r, is := skips[client]; is {
			if slices.Contains(required, client) {
				add("FAIL", name+": a client of the system itself is missing: "+r.detail)
			} else {
				add("SKIP", name+": "+r.detail)
			}
			continue
		}
		// The control. A client that does not open the honest page refuses everything, and its refusals say nothing about
		// the exclusions, the dates or the removal. It is asked before those cases and again after them.
		control := runs[client+"\t"+caseAfter].outcome == string(opened) && runs[client+"\t"+caseAfterAgain].outcome == string(opened)
		for _, c := range cases() {
			r, ran := runs[client+"\t"+c.id]
			text := name + " " + c.id + " " + c.host + ": "
			switch {
			case c.phase == phaseNote:
				if ran {
					lines = append(lines, "NOTE "+system+" "+text+r.outcome+": "+r.detail)
				}
			case c.phase == phaseLimit && r.outcome == string(opened) && knownOpen(system, client, c.id):
				lines = append(lines, "NOTE "+system+" "+text+r.outcome+": "+r.detail)
				findings = append(findings, "KNOWN LIMIT: "+system+" "+name+" "+c.id+": opened a page under "+c.host+" from a leaf that its name constraint check does not cover (p4b-proxy 10.3)")
			case !ran:
				add("FAIL", text+"not run")
			case c.want == opened && r.outcome == string(opened):
				add("PASS", text+r.outcome)
			case c.want == opened:
				add("FAIL", text+r.outcome+": "+r.detail)
				findings = append(findings, "FINDING: "+system+" "+name+" did not open the page of a blocked name with the root installed: "+r.detail)
			case r.outcome == string(opened):
				add("FAIL", text+"opened, and it must be refused")
				switch {
				case strings.HasPrefix(c.id, excludedPrefix):
					findings = append(findings, "SECURITY FINDING: "+strings.ToUpper(system+" "+name+" ACCEPTED A LEAF FOR THE EXCLUDED NAME "+c.host)+" ("+c.id+")")
				case c.phase == phaseLimit:
					findings = append(findings, "SECURITY FINDING: "+strings.ToUpper(system+" "+name+" ACCEPTED A FORGED LEAF FOR "+c.host)+" ("+c.id+"), and it was not known to take that form (p4b-proxy 10.3)")
				case c.id == caseExpired:
					findings = append(findings, "SECURITY FINDING: "+strings.ToUpper(system+" "+name+" ACCEPTED A LEAF PAST ITS END"))
				default:
					findings = append(findings, "FINDING: "+system+" "+name+" "+c.id+": the page opens where the root is not installed")
				}
			case r.outcome != string(refused):
				add("FAIL", text+r.outcome+", which is no certificate error: "+r.detail)
			case !control:
				add("FAIL", text+"not judged, this client did not open the honest page both before and after")
			case (c.phase == phaseInstalled || c.phase == phaseLimit) && otherReason(system, client, c, r.detail) != "":
				add("FAIL", text+"refused, and "+otherReason(system, client, c, r.detail)+": "+r.detail)
			default:
				add("PASS", text+r.outcome+": "+r.detail)
			}
		}
	}
	lines = append(lines, findings...)
	lines = append(lines, fmt.Sprintf("ostrust %s: %d PASS, %d FAIL, %d SKIP", system, pass, fail, skip))
	return lines, ok
}

func cmdVerdict(args []string, e env) error {
	fs := flag.NewFlagSet("verdict", flag.ContinueOnError)
	dir := fs.String("dir", "", "the directory of a run")
	system := fs.String("os", "", "linux, macos or windows")
	if err := parse(fs, args, e, dir, system); err != nil {
		return err
	}
	if requiredClients(*system) == nil {
		return fmt.Errorf("%w: -os is linux, macos or windows", errUsage)
	}
	results, err := readResults(*dir)
	if err != nil {
		return err
	}
	lines, ok := judge(*system, results)
	for _, l := range lines {
		fmt.Fprintln(e.stdout, l)
	}
	if !ok {
		return errors.New("verdict: at least one case failed")
	}
	return nil
}

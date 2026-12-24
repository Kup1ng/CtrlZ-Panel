package lint_test

// The fixture of `ctrlz adopt` (spec p7-panel-convert 11): scripts/adoptlab/old-host is a copy of the hand-made host layer of the
// live panel and scripts/adoptlab/old-layout.sh installs it on a CI runner. That the old layout really comes up is proved by the
// script itself in its GitHub job; what is held here is what that job cannot see: that the files called the server's are the
// server's, that the repository holds no address of a server and no hash that gives one away, that every secret file the script
// expects has something that makes it, that no placeholder is left without a value, and that the script refuses every machine
// but a runner.

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
)

func adoptlabRead(t *testing.T, rel string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "adoptlab", filepath.FromSlash(rel)))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// TestAdoptlabHostFilesAreTheServers: a file that files.sh calls exact has the hash the server's file had, no other line carries a
// hash, every file of the directory is installed by the list, and every line of the list names a file that is there.
// Mutations it catches: an edit of ctrlz-firewall-check (or any exact file), a CRLF checkout, a new file nobody installs, a list line whose
// file was renamed, a server hash of a file with placeholders is committed (on its line or in a comment of files.sh).
func TestAdoptlabHostFilesAreTheServers(t *testing.T) {
	whole := adoptlabRead(t, "old-host/files.sh")
	_, list, found := strings.Cut(whole, "HOST_FILES='\n")
	if !found {
		t.Fatal("files.sh has no HOST_FILES")
	}
	list, _, _ = strings.Cut(list, "'")
	listed := map[string]bool{}
	exact := 0
	for _, line := range strings.Split(strings.TrimSpace(list), "\n") {
		f := strings.Fields(line)
		if len(f) != 5 {
			t.Errorf("a line of HOST_FILES has %d fields, want name, destination, mode, kind, sha256: %q", len(f), line)
			continue
		}
		name, kind, want := f[0], f[3], f[4]
		listed[name] = true
		// Reading it is also the check that the file of this line is there.
		sum := sha256.Sum256([]byte(adoptlabRead(t, "old-host/"+name)))
		switch kind {
		case "exact":
			exact++
			if got := hex.EncodeToString(sum[:]); got != want {
				t.Errorf("%s is called exact and has SHA-256 %s, the server's file had %s", name, got, want)
			}
		case "template", "reconstructed":
			// The repository is public: the text around a placeholder is known, so the server's hash of the filled file can be
			// searched for the address.
			if want != "-" {
				t.Errorf("%s is %s and carries a hash of the server's file; write \"-\" and keep the hash outside the repository", name, kind)
			}
		default:
			t.Errorf("%s: kind %q is none of exact, template, reconstructed", name, kind)
		}
	}
	if exact < 9 {
		t.Errorf("only %d exact files were checked: the list is not read as it is written", exact)
	}
	if n := len(adoptlabSHA256.FindAllString(whole, -1)); n != exact {
		t.Errorf("files.sh holds %d SHA-256 values for %d exact files", n, exact)
	}
	dir := filepath.Join(repoRoot(t), "scripts", "adoptlab", "old-host")
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, _ := filepath.Rel(dir, p)
		rel = filepath.ToSlash(rel)
		// compose.env is installed by the script into the old tree, and the other two are not installed.
		if rel != "README.md" && rel != "files.sh" && rel != "compose.env" && !listed[rel] {
			t.Errorf("old-host/%s is in no line of HOST_FILES, so no runner gets it", rel)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

var (
	adoptlabSHA256 = regexp.MustCompile(`\b[0-9a-fA-F]{64}\b`)
	// A digest cut short still confirms a guess, so anything that reads as eight or more hex digits counts.
	adoptlabHexWord = regexp.MustCompile(`\b[0-9a-fA-F]{8,}\b`)
)

// TestAdoptlabReadmeHoldsNoDigest: README.md of old-host describes files with real addresses, so it names no hash of one, whole or
// cut short. The one hex word it may hold is the commit of the old tree.
// Mutation it catches: a server hash of a file with placeholders is committed (in the prose instead of files.sh).
func TestAdoptlabReadmeHoldsNoDigest(t *testing.T) {
	for _, word := range adoptlabHexWord.FindAllString(adoptlabRead(t, "old-host/README.md"), -1) {
		if word != "09ed8b57" {
			t.Errorf("old-host/README.md holds %q, which reads as a digest", word)
		}
	}
}

// adoptlabNames reads the list NAME='...' of files.sh.
func adoptlabNames(t *testing.T, name string) []string {
	t.Helper()
	_, rest, found := strings.Cut(adoptlabRead(t, "old-host/files.sh"), "\n"+name+"='")
	list, _, closed := strings.Cut(rest, "'")
	if !found || !closed {
		t.Fatalf("files.sh has no %s", name)
	}
	return strings.Fields(list)
}

// TestAdoptlabEverySecretHasAMaker: old-layout.sh ends by requiring exactly the secret files of SECRET_NAMES, so each name is
// either made by gen-secrets.sh or the `keys derive` it runs, or is a leftover that the script makes itself. This reads the tree
// of today, which has added names since the old one and removed none. A removed one would fail here and belongs to the leftovers.
// Mutations it catches: a leftover that nothing creates (proof_key, which D82 removed from the generator), a leftover dropped from
// files.sh, a name of the list misspelt or dropped.
func TestAdoptlabEverySecretHasAMaker(t *testing.T) {
	b, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "gen-secrets.sh"))
	if err != nil {
		t.Fatal(err)
	}
	src := regexp.MustCompile(`(?m)^\s*#.*$`).ReplaceAllString(string(b), "")
	made := map[string]bool{}
	for _, m := range regexp.MustCompile(`(?m)\$dir/([a-z0-9_]+)|^gen_(?:key|pub) ([a-z0-9_]+)`).FindAllStringSubmatch(src, -1) {
		made[m[1]+m[2]] = true
	}
	loop := regexp.MustCompile(`(?s)\nfor name in (pg_superuser_password.*?); do\n`).FindStringSubmatch(src)
	if loop == nil {
		t.Fatal("gen-secrets.sh has no list of passwords")
	}
	for _, name := range strings.Fields(strings.ReplaceAll(loop[1], "\\", " ")) {
		made[name] = true
	}
	for _, domain := range keyring.Domains() {
		made[keyring.FileName(domain)] = true
	}
	made[keyring.PublicFileName(keyring.DomainInviteSign)] = true

	listed := map[string]bool{}
	for _, name := range adoptlabNames(t, "SECRET_NAMES") {
		if listed[name] {
			t.Errorf("SECRET_NAMES holds %s twice", name)
		}
		listed[name] = true
	}
	if len(listed) != 47 {
		t.Errorf("SECRET_NAMES holds %d names, the server had 47", len(listed))
	}
	leftover := map[string]bool{}
	for _, name := range adoptlabNames(t, "LEFTOVER_SECRETS") {
		leftover[name] = true
		if !listed[name] {
			t.Errorf("the leftover %s is not in SECRET_NAMES", name)
		}
		if made[name] {
			t.Errorf("%s is called a leftover and gen-secrets.sh makes it", name)
		}
	}
	for name := range listed {
		if !made[name] && !leftover[name] {
			t.Errorf("nothing makes the secret %s: the old layout would never pass its secrets-names check", name)
		}
	}
}

// TestAdoptlabOldLayoutMakesEveryLeftover runs the loop of old-layout.sh that makes the leftovers, twice, on an empty directory.
// Mutations it catches: the loop walking its own list and forgetting one, a leftover written elsewhere, a second run that
// replaces a secret.
func TestAdoptlabOldLayoutMakesEveryLeftover(t *testing.T) {
	sh := adoptlabShell(t)
	_, body, found := strings.Cut(adoptlabRead(t, "old-layout.sh"), "\nfor name in $LEFTOVER_SECRETS; do\n")
	body, _, closed := strings.Cut(body, "\ndone\n")
	if !found || !closed {
		t.Fatal("old-layout.sh has no loop over LEFTOVER_SECRETS")
	}
	tree := t.TempDir()
	if err := os.Mkdir(filepath.Join(tree, "secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	files := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "adoptlab", "old-host", "files.sh"))
	script := "set -eu\ncommand -v openssl >/dev/null || exit 77\ntree=$1\n. \"$2\"\nfor name in $LEFTOVER_SECRETS; do\n" + body + "\ndone\n"
	read := map[string]string{}
	for run := 1; run <= 2; run++ {
		out, err := exec.Command(sh, "-c", script, "leftovers", filepath.ToSlash(tree), files).CombinedOutput()
		var exit *exec.ExitError
		if errors.As(err, &exit) && exit.ExitCode() == 77 {
			t.Skip("no openssl for this shell")
		}
		if err != nil {
			t.Fatalf("run %d: %v\n%s", run, err, out)
		}
		for _, name := range adoptlabNames(t, "LEFTOVER_SECRETS") {
			b, err := os.ReadFile(filepath.Join(tree, "secrets", name))
			if err != nil {
				t.Fatalf("run %d: the leftover %s was not made: %v", run, name, err)
			}
			// openssl of Git Bash ends its line with CR LF; the runner's writes the 49 bytes the server holds.
			value := strings.TrimRight(string(b), "\r\n")
			if len(value) != 48 {
				t.Errorf("run %d: %s holds %d characters, want 48", run, name, len(value))
			}
			// The message names the file and never its value.
			if run == 2 && value != read[name] {
				t.Errorf("a second run replaced %s", name)
			}
			read[name] = value
		}
	}
}

// TestAdoptlabForwardChainsAreCopies: each of the two tables alone has to keep the bridges closed, so their forward chains are
// the same rules (the server's fw-tools.sh refuses a file where they differ). The two rules added by reconstruction went into both.
// Mutation it catches: a rule edited or added in one of the two tables.
func TestAdoptlabForwardChainsAreCopies(t *testing.T) {
	text := adoptlabRead(t, "old-host/firewall.nft")
	var chains [][]string
	in := false
	for _, line := range strings.Split(text, "\n") {
		trim := strings.TrimSpace(line)
		switch {
		case trim == "chain forward {":
			in = true
			chains = append(chains, nil)
		case in && trim == "}":
			in = false
		case in && trim != "" && !strings.HasPrefix(trim, "#") && !strings.HasPrefix(trim, "type filter hook"):
			chains[len(chains)-1] = append(chains[len(chains)-1], trim)
		}
	}
	if len(chains) != 2 || len(chains[0]) < 40 {
		t.Fatalf("want two forward chains of more than 40 rules, got %d", len(chains))
	}
	if a, b := strings.Join(chains[0], "\n"), strings.Join(chains[1], "\n"); a != b {
		t.Errorf("the forward chains of inet ctrlz and inet ctrlz_panel differ:\n--- ctrlz\n%s\n--- ctrlz_panel\n%s", a, b)
	}
}

var (
	adoptlabIPv4 = regexp.MustCompile(`(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?:/[0-9]{1,2})?`)
	adoptlabIPv6 = regexp.MustCompile(`[0-9A-Fa-f]{0,4}(?::[0-9A-Fa-f]{0,4}){2,7}(?:/[0-9]{1,3})?`)
	adoptlabMAC  = regexp.MustCompile(`(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}`)
)

// adoptlabSpecial are the prefixes a file may name: the IANA special-purpose sets of the firewall, written out.
var adoptlabSpecial = map[string]bool{
	"0.0.0.0/8": true, "10.0.0.0/8": true, "100.64.0.0/10": true, "127.0.0.0/8": true, "169.254.0.0/16": true, "172.16.0.0/12": true,
	"192.0.0.0/24": true, "192.0.2.0/24": true, "192.88.99.0/24": true, "192.168.0.0/16": true, "198.18.0.0/15": true,
	"198.51.100.0/24": true, "203.0.113.0/24": true, "224.0.0.0/4": true, "240.0.0.0/4": true,
	"::/96": true, "::ffff:0:0/96": true, "64:ff9b::/96": true, "64:ff9b:1::/48": true, "100::/64": true, "2001::/23": true,
	"2001::/32": true, "2001:db8::/32": true, "2002::/16": true, "3fff::/20": true, "5f00::/16": true, "::/128": true,
	"fc00::/7": true, "fe80::/10": true, "fec0::/10": true, "ff00::/8": true,
}

// adoptlabHostAllowed: an address of one host is a made-up one, of the documentation ranges, the loopback or "any".
func adoptlabHostAllowed(a netip.Addr) bool {
	if a.IsLoopback() || a.IsUnspecified() {
		return true
	}
	for _, p := range []string{"192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24"} {
		if netip.MustParsePrefix(p).Contains(a) {
			return true
		}
	}
	return a == netip.MustParseAddr("fe80::1")
}

// adoptlabAddressProblems lists what of text could be an address of a real machine. The repository is public, and the addresses of
// the servers, private ones included, stand in the fixture as placeholders only.
func adoptlabAddressProblems(name, text string) []string {
	var out []string
	judge := func(token string) {
		if strings.Contains(token, "/") {
			if _, err := netip.ParsePrefix(token); err != nil || adoptlabSpecial[token] {
				return
			}
			out = append(out, name+": the prefix "+token)
			return
		}
		if a, err := netip.ParseAddr(token); err == nil && !adoptlabHostAllowed(a) {
			out = append(out, name+": the address "+token)
		}
	}
	// A match inside a longer word is none: "'...'::bytea" of the seed's SQL holds "::b" and no address.
	word := func(i int) bool {
		return i >= 0 && i < len(text) && (text[i] == '_' || text[i] >= '0' && text[i] <= '9' || text[i]|0x20 >= 'a' && text[i]|0x20 <= 'z')
	}
	for _, shape := range []*regexp.Regexp{adoptlabIPv4, adoptlabIPv6} {
		for _, at := range shape.FindAllStringIndex(text, -1) {
			if !word(at[0]-1) && !word(at[1]) {
				judge(text[at[0]:at[1]])
			}
		}
	}
	for _, mac := range adoptlabMAC.FindAllString(text, -1) {
		// 02: is a locally administered address, which no card is sold with.
		if !strings.HasPrefix(mac, "02:") {
			out = append(out, name+": the MAC "+mac)
		}
	}
	return out
}

var adoptlabLiveDetail = regexp.MustCompile(`(?i)\beth[0-9]+\b|mptcp|only cover`)

// TestAdoptlabHoldsNoAddressOfAServer. Mutations it catches: a placeholder filled in and committed, the server's notes copied
// back byte for byte.
func TestAdoptlabHoldsNoAddressOfAServer(t *testing.T) {
	root := filepath.Join(repoRoot(t), "scripts", "adoptlab")
	files := 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		files++
		rel, _ := filepath.Rel(root, p)
		for _, problem := range adoptlabAddressProblems(filepath.ToSlash(rel), string(b)) {
			t.Error(problem)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// The server's notes also say how it is wired and what of it was not hardened; this repository is public, so the fixture
	// names the wires by their placeholders and repeats no open point.
	for _, name := range []string{"old-host/README-firewall", "old-host/firewall.nft"} {
		if found := adoptlabLiveDetail.FindString(adoptlabRead(t, name)); found != "" {
			t.Errorf("%s holds %q, a detail of the live server's notes", name, found)
		}
	}
	if files < 20 {
		t.Fatalf("only %d files were read", files)
	}
}

func TestAdoptlabAddressRuleCanFail(t *testing.T) {
	// Built from parts, so that this file does not hold the shapes the rule refuses.
	join := func(sep string, parts ...string) string { return strings.Join(parts, sep) }
	for name, text := range map[string]string{
		"a public address":      "allow " + join(".", "8", "8", "4", "4"),
		"a private address":     "allow " + join(".", "192", "168", "10", "11"),
		"a public prefix":       "ip daddr " + join(".", "8", "8", "4", "0") + "/24",
		"a link-local router":   "via " + join(":", "fe80", "", "5ea6", "2dff", "fe3d", "717f"),
		"a hardware address":    "ether saddr " + join(":", "5c", "a6", "2d", "3d", "71", "7f"),
		"a global IPv6 address": "allow " + join(":", "2a01", "4f8", "", "1"),
	} {
		if len(adoptlabAddressProblems("planted", text)) == 0 {
			t.Errorf("%s passed: %q", name, text)
		}
	}
	allowed := "'x'::bytea and ::bigint\nallow 198.51.100.101\nelements = { 10.0.0.0/8, fc00::/7 }\ndefault via fe80::1 lladdr 02:00:00:00:00:01\nat 12:34:56 on 0.0.0.0\n"
	if got := adoptlabAddressProblems("planted", allowed); len(got) != 0 {
		t.Errorf("the made-up addresses of the fixture were refused: %v", got)
	}
}

// TestAdoptlabEveryPlaceholderHasAValue: the names the files of old-host use and the names old-layout.sh gives a value are the same
// set. Mutations it catches: a new placeholder without a value (the runner would stop there), a value nothing uses any more.
func TestAdoptlabEveryPlaceholderHasAValue(t *testing.T) {
	used := map[string]bool{}
	placeholder := regexp.MustCompile(`%%([A-Z0-9_]+)%%`)
	root := filepath.Join(repoRoot(t), "scripts", "adoptlab", "old-host")
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		// README.md and files.sh speak of placeholders and are never filled.
		if err != nil || d.IsDir() || d.Name() == "README.md" || d.Name() == "files.sh" {
			return err
		}
		b, err := os.ReadFile(p)
		for _, m := range placeholder.FindAllStringSubmatch(string(b), -1) {
			used[m[1]] = true
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	script := adoptlabRead(t, "old-layout.sh")
	_, block, found := strings.Cut(script, "<<VALUES\n")
	block, _, closed := strings.Cut(block, "\nVALUES\n")
	if !found || !closed {
		t.Fatal("old-layout.sh has no VALUES block")
	}
	given := map[string]bool{}
	for _, line := range strings.Split(block, "\n") {
		name, _, _ := strings.Cut(line, "=")
		given[name] = true
	}
	// The script reads some values back for its checks; they are placeholders of the files all the same.
	names := func(m map[string]bool) string {
		var out []string
		for k := range m {
			out = append(out, k)
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	if names(used) != names(given) {
		t.Errorf("placeholders used by old-host: %s\nvalues given by old-layout.sh: %s", names(used), names(given))
	}
}

// adoptlabShell is the host's sh, or the one of Git for Windows.
func adoptlabShell(t *testing.T) string {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err == nil {
		return sh
	}
	git := `C:\Program Files\Git\usr\bin\sh.exe`
	if _, statErr := os.Stat(git); statErr != nil {
		t.Skip("no sh on PATH")
	}
	return git
}

// TestAdoptlabOldLayoutRefusesAnythingButARunner runs the script as on a machine that is not a GitHub-hosted runner, with stand-ins
// for the commands it would start: it refuses before any of them.
// Mutations it catches: the refusal removed, weakened to one of the two marks of a runner, or moved below the first command.
func TestAdoptlabOldLayoutRefusesAnythingButARunner(t *testing.T) {
	sh := adoptlabShell(t)
	stubs := t.TempDir()
	trace := filepath.ToSlash(filepath.Join(stubs, "started"))
	for _, name := range []string{"id", "git", "docker", "systemctl", "apt-get", "install", "nft", "iptables", "ip"} {
		body := "#!/bin/sh\necho " + name + " >> '" + trace + "'\nexit 1\n"
		if err := os.WriteFile(filepath.Join(stubs, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "adoptlab", "old-layout.sh"))
	for name, marks := range map[string][]string{
		"a developer's machine": nil,
		"a self-hosted runner":  {"GITHUB_ACTIONS=true", "RUNNER_ENVIRONMENT=self-hosted"},
		"one mark only":         {"RUNNER_ENVIRONMENT=github-hosted"},
		"the other mark only":   {"GITHUB_ACTIONS=true"},
	} {
		cmd := exec.Command(sh, script, "some-ref")
		cmd.Env = append([]string{"PATH=" + stubs}, marks...)
		out, err := cmd.CombinedOutput()
		if err == nil {
			t.Errorf("%s: the script did not refuse", name)
		}
		if !strings.Contains(string(out), "not a GitHub-hosted runner") {
			t.Errorf("%s: it ended for another reason: %s", name, out)
		}
		if b, err := os.ReadFile(filepath.FromSlash(trace)); err == nil {
			t.Fatalf("%s: it started %q before refusing", name, strings.TrimSpace(string(b)))
		}
	}
}

// TestAdoptlabInstallsEveryRenewUnit: the conversion stops, disables and enables these units, so the old layout has to hold all of
// them, and its timer must never fire on a runner. Mutations it catches: a unit added to deploy/host/systemd that the fixture does
// not install, the renew script not installed, the drop-in that keeps the timer from ordering a certificate dropped.
func TestAdoptlabInstallsEveryRenewUnit(t *testing.T) {
	script := adoptlabRead(t, "old-layout.sh")
	units, err := os.ReadDir(filepath.Join(repoRoot(t), "deploy", "host", "systemd"))
	if err != nil {
		t.Fatal(err)
	}
	if len(units) < 3 {
		t.Fatalf("only %d units were found", len(units))
	}
	for _, unit := range units {
		if !strings.Contains(script, `"$repo/deploy/host/systemd/`+unit.Name()+`"`) {
			t.Errorf("old-layout.sh does not install %s", unit.Name())
		}
	}
	for _, want := range []string{
		`"$repo/deploy/host/ctrlz-acme-renew" /usr/local/sbin/ctrlz-acme-renew`,
		"ctrlz-acme-renew.timer.d/adoptlab.conf <<'TIMER'\n[Timer]\nOnCalendar=\nOnCalendar=2099-01-01 00:00:00\nRandomizedDelaySec=0\nPersistent=false\nTIMER\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("old-layout.sh lacks %q", want)
		}
	}
}

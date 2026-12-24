package lint_test

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The verbs of host-adopt.sh run while the hand-made panel serves users (p7-panel-convert 3), so each may only read. Every program a verb
// starts that could change the host is a stub that records its arguments, and the record is held to a list of reads. What the real docker,
// psql and ClickHouse answer is asked against the old stack at the end of scripts/adoptlab/old-layout.sh.
//
// Mutations: a `docker restart` or `rm` in any verb, a query without the read-only session, a second statement behind a `;`, a ClickHouse
// client without `--readonly 1`, or another command in the hub's network namespace, fails here.
func TestHostAdoptScriptOnlyReads(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin, work := t.TempDir(), t.TempDir()
	calls, stdin, point := filepath.Join(work, "calls"), filepath.Join(work, "stdin"), filepath.Join(work, "volume")
	if err := os.MkdirAll(point, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(point, "hub_tls.spki"), []byte("pin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A call is its name and arguments, each ended by US, and the call by RS: a query holds newlines.
	record := "{ printf '%s\\037' \"${0##*/}\" \"$@\"; printf '\\036'; } >> '" + filepath.ToSlash(calls) + "'\n"
	answers := map[string]string{
		"docker": `case "$1 $2" in
  "ps -aq") echo c1 ;;
  "volume inspect") echo '` + filepath.ToSlash(point) + `' ;;
  "exec -i") cat >> '` + filepath.ToSlash(stdin) + `' ;;
  *) case "$*" in *State.Pid*) echo 4242 ;; esac ;;
esac
`,
		"nsenter": "", "chronyc": "", "du": "echo '12 x'\n", "dd": "cat \"${1#if=}\"\n", "ss": "", "ip": "", "nft": "", "systemctl": "",
	}
	for name, body := range answers {
		if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+record+body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "internal", "hostops", "adoptscript", "host-adopt.sh"))
	run := func(args ...string) (int, string) {
		cmd := exec.Command(sh, append([]string{script}, args...)...)
		cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"))
		b, err := cmd.CombinedOutput()
		if ee, ok := err.(*exec.ExitError); ok {
			return ee.ExitCode(), string(b)
		} else if err != nil {
			t.Fatal(err)
		}
		return 0, string(b)
	}
	recorded := func() [][]string {
		b, _ := os.ReadFile(calls)
		_ = os.Remove(calls)
		var out [][]string
		for _, c := range strings.Split(string(b), "\x1e") {
			if c != "" {
				out = append(out, strings.Split(strings.TrimSuffix(c, "\x1f"), "\x1f"))
			}
		}
		return out
	}
	psql := []string{"docker", "exec", "-u", "postgres", "c1", "psql", "-X", "-qAt", "-v", "ON_ERROR_STOP=1", "-d", "ctrlz",
		"-c", "SET default_transaction_read_only = on", "-c"}
	isRead := func(c []string) bool {
		line := strings.Join(c, " ")
		switch c[0] {
		case "docker":
			switch {
			case len(c) > 2 && (c[1] == "ps" || c[1] == "inspect"):
				return true
			case len(c) > 2 && c[1] == "volume" && (c[2] == "ls" || c[2] == "inspect"):
				return true
			case len(c) == len(psql)+1 && slices.Equal(c[:len(psql)], psql):
				q := c[len(psql)]
				return strings.HasPrefix(q, "SELECT ") && !strings.Contains(q, ";")
			}
			return line == "docker exec -i c1 sh -s"
		case "nsenter":
			return line == "nsenter -t 4242 -n ss -Htn state established ( sport = :9443 )"
		case "chronyc":
			return line == "chronyc -n clients"
		case "du":
			return len(c) == 4 && c[1] == "-sk" && c[2] == "--"
		case "dd":
			return regexp.MustCompile(`^dd if=\S+ bs=256 count=1 iflag=nofollow status=none$`).MatchString(line)
		}
		return false
	}
	// Each verb, with the one program it cannot do without: a verb that asks nothing would pass the list of reads.
	for verb, needs := range map[string]string{
		"stack": "docker inspect", "volumes": "du -sk", "db-nodes": "docker exec", "db-enrolments": "docker exec", "db-hold": "docker exec",
		"db-foreign": "docker exec", "ch-version": "docker exec", "ch-access": "docker exec", "hub-peers": "nsenter -t", "time-clients": "chronyc -n", "hub-pin": "dd if=",
	} {
		code, out := run(verb)
		if code != 0 {
			t.Errorf("%s: exit %d, %q", verb, code, out)
		}
		seen := false
		for _, c := range recorded() {
			if !isRead(c) {
				t.Errorf("%s: not a read: %q", verb, c)
			}
			seen = seen || strings.HasPrefix(strings.Join(c, " "), needs)
		}
		if !seen {
			t.Errorf("%s: it never ran %q", verb, needs)
		}
	}
	// The programs for the ClickHouse container go in on standard input, one a verb. That of ch-access writes nothing.
	_ = os.Remove(stdin)
	run("ch-access")
	recorded()
	if access := slurp(t, stdin); strings.Contains(access, ">") || regexp.MustCompile(`\b(rm|mv|cp|tee|touch|chmod|chown|sed|clickhouse-client)\b`).MatchString(access) {
		t.Errorf("ch-access does more than read: %q", access)
	}
	_ = os.Remove(stdin)
	run("ch-version")
	recorded()
	inside := slurp(t, stdin)
	if !regexp.MustCompile(`clickhouse-client --config-file "\$dir/client\.xml" --readonly 1 --query 'SELECT [^';]*'\n`).MatchString(inside) {
		t.Errorf("the ClickHouse query is not a read-only one: %q", inside)
	}
	if strings.Count(inside, "clickhouse-client") != 1 {
		t.Errorf("more than one client runs in the container: %q", inside)
	}
	for _, bad := range [][]string{{}, {"restart"}, {"stack", "volumes"}} {
		if code, _ := run(bad...); code == 0 {
			t.Errorf("%v: exit 0", bad)
		}
		if got := recorded(); len(got) != 0 {
			t.Errorf("%v: it ran %q", bad, got)
		}
	}
}

// The program of ch-access, run over files as the server writes them. It is taken out of the script and pointed at a directory of the
// test; that the real server keeps its entities there and writes them so is asked by scripts/adoptlab/old-layout.sh.
//
// Mutations: allowing a policy by its short name, and so tenant_only on one table; printing the line of a USER, which holds the hash of a
// password; passing a directory that holds none of the entities of access.sql.
func TestHostAdoptCHAccessProgram(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	script := slurp(t, filepath.Join(repoRoot(t), "internal", "hostops", "adoptscript", "host-adopt.sh"))
	_, verb, found := strings.Cut(strings.ReplaceAll(script, "\r\n", "\n"), "\n  ch-access)\n")
	_, program, opened := strings.Cut(verb, "<<'INSIDE'")
	_, program, lineEnd := strings.Cut(program, "\n")
	program, _, closed := strings.Cut(program, "\nINSIDE\n")
	if !found || !opened || !lineEnd || !closed || !strings.Contains(program, "dir=/var/lib/clickhouse/access\n") {
		t.Fatal("the program of ch-access was not found")
	}
	ours := []string{
		"ATTACH ROW POLICY tenant_only ON ctrlz.* FOR SELECT USING tenant_id = toUUID(getSetting('SQL_tenant_id')) TO ID('a');\n",
		"ATTACH ROW POLICY maintenance ON ctrlz.* FOR SELECT USING 1 TO ID('b');\n",
		"ATTACH QUOTA reader KEYED BY client_key FOR INTERVAL 1 minute MAX queries = 3000 TO ID('a');\n",
	}
	run := func(files []string) (string, error) {
		t.Helper()
		dir := t.TempDir()
		for i, content := range files {
			if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("%02d.sql", i)), []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		cmd := exec.Command(sh, "-s")
		cmd.Stdin = strings.NewReader(strings.Replace(program, "dir=/var/lib/clickhouse/access\n", "dir='"+filepath.ToSlash(dir)+"'\n", 1) + "\n")
		out, err := cmd.Output()
		return string(out), err
	}
	if out, err := run(ours); err != nil || out != "" {
		t.Errorf("the entities of access.sql: %q, %v", out, err)
	}
	foreign := []string{
		"ATTACH ROW POLICY open ON ctrlz.* FOR SELECT USING 1 TO ID('a');\n",
		"ATTACH ROW POLICY tenant_only ON ctrlz.dns_raw FOR SELECT USING 1 TO ID('a');\n",
		"ATTACH QUOTA wide TO ID('a');\n",
		"ATTACH USER intruder IDENTIFIED WITH sha256_hash BY 'abcdef';\nATTACH GRANT SELECT ON ctrlz.* TO intruder;\n",
		"ATTACH ROLE everything;\n",
		"ATTACH SETTINGS PROFILE loose SETTINGS readonly = 0;\n",
		"something else\n",
	}
	out, err := run(append(slices.Clone(ours), foreign...))
	want := "ROW POLICY open ON ctrlz.*\nROW POLICY tenant_only ON ctrlz.dns_raw\nQUOTA wide\nUSER intruder\nROLE everything\n" +
		"SETTINGS PROFILE loose\na file of the access directory that is no entity\n"
	if err != nil || out != want {
		t.Errorf("planted entities: %q, %v", out, err)
	}
	for i := range ours {
		if _, err := run(slices.Delete(slices.Clone(ours), i, i+1)); err == nil {
			t.Errorf("without entity %d of access.sql the directory passed", i)
		}
	}
}

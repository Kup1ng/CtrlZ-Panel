package vmlab

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// The words of the first catalogue night (scripts/night/firstcat.sh) are the runbook's commands, which the lab types and the
// night's kit carries. The runbook lives in the workspace and is not published, so the comparison runs where the runbook is:
// CTRLZ_FIRSTCAT_RUNBOOK names it. It must be run so before the kit is hashed.

const nightWordsEnv = "CTRLZ_FIRSTCAT_RUNBOOK"

func nightWords(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(scriptDir(t), "..", "night", "firstcat.sh"))
	if err != nil {
		t.Fatal(err)
	}
	return strings.ReplaceAll(string(b), "\r", "")
}

var (
	reWordsBlock   = regexp.MustCompile(`(?ms)^# runbook: block\n(.*?)^# runbook: end\n`)
	reWordsReading = regexp.MustCompile(`(?ms)<<'SQL'\n(.*?)^SQL\n`)
	// A word that is one command: its body, on the line of its name.
	reWordsLine = regexp.MustCompile(`(?m)^([a-z_]+)\(\) \{ (.*); \}$`)
	reFenced    = regexp.MustCompile("(?ms)^```(sh|sql)\n(.*?)^```$")
)

// oneLineWords are the words of the file outside its blocks that are one command: name and body.
func oneLineWords(words string) [][]string {
	return reWordsLine.FindAllStringSubmatch(reWordsBlock.ReplaceAllString(words, ""), -1)
}

// wordsAsTyped are the words that are one command, as the runbook writes that command: the file a night hands to a word is
// spelled there in the runbook's own way.
var wordsAsTyped = map[string]string{
	"night_verify": "sudo /usr/local/sbin/ctrlz bundle verify FILE",
	"night_import": "sudo /usr/local/sbin/ctrlz bundle import /root/firstcat-night/services-<version>.ctrlz",
}

// nightWordsAgainst compares the words file with the text of the runbook and returns what differs.
func nightWordsAgainst(words, runbook string) []string {
	var p problems
	var shBlocks, statements []string
	for _, m := range reFenced.FindAllStringSubmatch(runbook, -1) {
		if m[1] == "sh" {
			shBlocks = append(shBlocks, m[2])
			continue
		}
		// The reading of section 5 is one block of statements with a blank line between them.
		for _, s := range strings.Split(strings.TrimRight(m[2], "\n"), "\n\n") {
			statements = append(statements, s+"\n")
		}
	}
	for _, c := range []struct {
		what      string
		have      *regexp.Regexp
		inRunbook []string
	}{{"block of commands", reWordsBlock, shBlocks}, {"statement of the reading", reWordsReading, statements}} {
		var have []string
		for _, m := range c.have.FindAllStringSubmatch(words, -1) {
			have = append(have, m[1])
		}
		for _, h := range have {
			if !slices.Contains(c.inRunbook, h) {
				p.add("words", "a %s of the words file is not in the runbook:\n%s", c.what, h)
			}
		}
		for _, r := range c.inRunbook {
			if !slices.Contains(have, r) {
				p.add("words", "a %s of the runbook is not in the words file:\n%s", c.what, r)
			}
		}
	}
	for _, m := range oneLineWords(words) {
		typed, ok := wordsAsTyped[m[1]]
		if !ok {
			typed = m[2]
		}
		if !strings.Contains(runbook, "`"+typed+"`") {
			p.add("words", "the runbook does not type the command of %s: %s", m[1], typed)
		}
	}
	return p
}

// Mutations that fail it: a marker dropped or a block of the words file moved out of its markers; a reading that is no
// heredoc; a one-line word written over two lines; and, with the runbook named, any command that the two files no longer
// share.
func TestNightWordsAreTheRunbooks(t *testing.T) {
	words := nightWords(t)
	if n := len(reWordsBlock.FindAllString(words, -1)); n != 3 {
		t.Errorf("%d blocks of commands, want three: the read-outs, the files in the inbox and the setting aside", n)
	}
	if n := len(reWordsReading.FindAllString(words, -1)); n != 3 {
		t.Errorf("%d statements of the reading, want three", n)
	}
	var one []string
	for _, m := range oneLineWords(words) {
		one = append(one, m[1])
	}
	want := []string{"night_backup", "night_verify", "night_import", "night_doctor", "night_remove", "compiler_reasons", "inbox_list", "inbox_empty",
		"inbox_open", "inbox_close", "inbox_aside", "health", "node_log", "dns_restart", "aside_end", "aside_drop"}
	if !slices.Equal(one, want) {
		t.Errorf("the one-line words are %v, want %v", one, want)
	}
	path := os.Getenv(nightWordsEnv)
	if path == "" {
		t.Logf("%s is not set: the words are not compared with the runbook here", nightWordsEnv)
		return
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range nightWordsAgainst(words, strings.ReplaceAll(string(b), "\r", "")) {
		t.Error(p)
	}
}

// The comparison can fail, on a made-up runbook that matches the file and then on each break of it: without the runbook of
// the workspace the test above compares nothing.
//
// Mutation: a comparison that looks only one way, or that takes a command for another that holds it.
func TestNightWordsComparisonRefusesEachBreak(t *testing.T) {
	words := nightWords(t)
	var rb strings.Builder
	for _, m := range reWordsBlock.FindAllStringSubmatch(words, -1) {
		rb.WriteString("```sh\n" + m[1] + "```\n")
	}
	var readings []string
	for _, m := range reWordsReading.FindAllStringSubmatch(words, -1) {
		readings = append(readings, m[1])
	}
	rb.WriteString("```sql\n" + strings.Join(readings, "\n") + "```\n")
	for _, m := range oneLineWords(words) {
		typed, ok := wordsAsTyped[m[1]]
		if !ok {
			typed = m[2]
		}
		rb.WriteString("do `" + typed + "`\n")
	}
	good := rb.String()
	if p := nightWordsAgainst(words, good); len(p) != 0 {
		t.Fatalf("a runbook of the same commands was refused:\n%s", strings.Join(p, "\n"))
	}
	for name, edit := range map[string][2]string{
		"a command of a block changed": {"sleep 1; done", "sleep 2; done"},
		"a statement changed":          {"min(origin), max(origin)", "max(origin)"},
		"a one-line command changed":   {"do `rm -r /root/firstcat-night`", "do `rm -rf /root/firstcat-night`"},
		"a command longer than a word": {"do `systemctl restart ctrlz-agent`", "do `systemctl restart ctrlz-agent ctrlz-dns`"},
		"a block only the runbook has": {"```sql\n", "```sh\nreboot\n```\n```sql\n"},
		"a statement only it has":      {"```sql\n", "```sql\nselect 1;\n\n"},
	} {
		if !strings.Contains(good, edit[0]) {
			t.Fatalf("%s: the edit finds nothing", name)
		}
		if len(nightWordsAgainst(words, strings.Replace(good, edit[0], edit[1], 1))) == 0 {
			t.Errorf("%s passed", name)
		}
	}
}

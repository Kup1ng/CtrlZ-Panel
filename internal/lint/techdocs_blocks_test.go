package lint_test

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A block of a guide is pasted as one piece into a shell that goes on after a line that failed. A `cd` that is refused (a
// directory root alone may enter) leaves the shell in the owner's home, and the next `sudo mv` or `rm` with a relative path then
// works on the home, SSH keys included. So a command that moves or deletes by a relative path runs only behind `&&` (or inside
// `sh -e`), and a relative path under sudo after a `cd` stands in the same chain as that `cd`.

var (
	chainSeparator = regexp.MustCompile(`&&|\|\||;|\|`)
	// `sh -c '`, `bash -ec '`, `sh -e -c '`: a script in quotes, and whether it stops at a command that failed.
	quotedScript = regexp.MustCompile(`\b(?:ba)?sh((?: -[a-z]+)+) '`)
	stopsOnError = regexp.MustCompile(`-[a-z]*e`)
	// A value the reader replaces (FILE, COPY/.) and the things that are no path: modes, owner:group, unit names.
	placeholderWord = regexp.MustCompile(`^[A-Z][A-Z0-9_]*(/.*)?$`)
	noPathWord      = regexp.MustCompile(`^([0-9]+|[a-z_-]+:[a-z_-]*|.*\.(timer|service))$`)
	fileNameWord    = regexp.MustCompile(`\.(yml|yaml|json|txt|pub|key|env|sql|sh|conf)$`)
)

// bare is a word without the quotes and brackets a shell takes off.
func bare(word string) string { return strings.Trim(word, `'"(){}`) }

// relativeWord says that a word, read as a path, is one that depends on the directory of the shell.
func relativeWord(word string) bool {
	w := bare(word)
	if w == "" || strings.ContainsAny(w[:1], `-/~$!\+<>`) || strings.Contains(w, ">&") {
		return false
	}
	return !placeholderWord.MatchString(w) && !noPathWord.MatchString(w)
}

// movesOrDeletesRelative says that the command takes away something named relative to the current directory.
func movesOrDeletesRelative(words []string) bool {
	// A find takes something away through what it runs on the files it finds, or by -delete.
	deletes := slices.ContainsFunc(words, func(w string) bool { return w == "mv" || w == "rm" || w == "-delete" })
	docker := false // `docker volume rm x` and `docker compose rm x` name no file
	for i, w := range words {
		switch bare(w) {
		case "docker":
			docker = true
		case "mv", "rm", "rmdir", "shred":
			if !docker && slices.ContainsFunc(words[i+1:], relativeWord) {
				return true
			}
		case "find":
			// The roots of find are the words before its first expression; what it takes away lies under them.
			for _, root := range words[i+1:] {
				if strings.HasPrefix(bare(root), "-") || root == "!" || root == `\(` {
					break
				}
				if deletes && relativeWord(root) {
					return true
				}
			}
		}
	}
	return false
}

// sudoRelative says that the command runs as root on something named relative to the current directory. asRoot says that it stands
// in a script sudo runs, where no word of its own says so.
func sudoRelative(words []string, asRoot bool) bool {
	at := slices.IndexFunc(words, func(w string) bool { return bare(w) == "sudo" })
	if at < 0 && !asRoot {
		return false
	}
	file := false
	for _, word := range words[at+1:] {
		w := bare(word)
		switch w {
		case "mkdir", "chown", "chmod", "cp", "mv", "rm", "rmdir", "tee", "ln", "install", "touch", "truncate", "shred", "find":
			file = true
			continue
		case ".", "..":
			return true
		}
		if strings.HasPrefix(w, "./") || strings.HasPrefix(w, "../") || strings.HasSuffix(w, "=.") {
			return true
		}
		if relativeWord(word) && (file || fileNameWord.MatchString(w)) {
			return true
		}
	}
	return false
}

// openBrackets is how many ( a piece of a line opens and does not close. An escaped bracket belongs to find and opens nothing.
func openBrackets(part string) int {
	part = strings.NewReplacer(`\(`, "", `\)`, "").Replace(part)
	return strings.Count(part, "(") - strings.Count(part, ")")
}

// unsafeLines returns the lines of one block, each with why it may act in a directory nobody chose.
func unsafeLines(block []string) []string {
	var bad []string
	chain, cdChain := 0, -1
	pending := ""                                 // the separator that joins the next command to the one before it
	script, strict, asRoot := false, false, false // inside the quotes of `sh -c '...'`; it stops on an error; sudo runs it
	depth, cdDepth := 0, 0                        // open brackets: a `cd` inside ( ) ends with them
	for i := 0; i < len(block); i++ {
		line := strings.TrimSpace(block[i])
		for strings.HasSuffix(line, `\`) && i+1 < len(block) {
			i++
			line = strings.TrimSuffix(line, `\`) + " " + strings.TrimSpace(block[i])
		}
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		inScript := script
		if m := quotedScript.FindStringSubmatchIndex(line); m != nil && !script {
			inScript = true
			strict = stopsOnError.MatchString(line[m[2]:m[3]])
			asRoot = slices.Contains(strings.Fields(line[:m[0]]), "sudo")
		}
		if inScript && strings.Count(line, "'")%2 == 1 {
			script = !script
		}
		end := len(line) // where the quotes of the script close, if they do on this line
		if inScript && !script {
			end = strings.LastIndex(line, "'")
		}
		var seps []string
		for _, at := range chainSeparator.FindAllStringIndex(line, -1) {
			sep := line[at[0]:at[1]]
			if sep == ";" && inScript && strict && at[0] < end {
				sep = "&&" // under `sh -e` the next command runs only if this one worked
			}
			seps = append(seps, sep)
		}
		parts := chainSeparator.Split(line, -1)
		before := pending
		for n, part := range parts {
			if n > 0 {
				before = seps[n-1]
			}
			words := strings.Fields(part)
			if len(words) == 0 {
				continue
			}
			if before != "&&" && before != "|" {
				chain++
			}
			if movesOrDeletesRelative(words) && before != "&&" {
				bad = append(bad, "moves or deletes by a relative path with no `&&` before it: "+line)
			}
			if cdChain >= 0 && cdChain != chain && sudoRelative(words, inScript && asRoot) {
				bad = append(bad, "sudo on a relative path outside the chain of the `cd` before it: "+line)
			}
			if slices.ContainsFunc(words, func(w string) bool { return bare(w) == "cd" }) {
				cdChain = chain
				cdDepth = depth + openBrackets(part)
			}
			depth += openBrackets(part)
			if cdChain >= 0 && depth < cdDepth {
				cdChain = -1
			}
		}
		pending = ""
		// A line that ends with a separator leaves an empty last part; under `sh -e` a line end stops on failure as `&&` does.
		if n := len(parts); n > 1 && strings.TrimSpace(parts[n-1]) == "" {
			pending = seps[n-2]
		} else if script && strict {
			pending = "&&"
		}
	}
	return bad
}

// fencedBlocks are the code blocks of a page, without their fences.
func fencedBlocks(text string) [][]string {
	var blocks [][]string
	var block []string
	open := false
	for _, line := range strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			if open {
				blocks = append(blocks, block)
				block = nil
			}
			open = !open
			continue
		}
		if open {
			block = append(block, line)
		}
	}
	return blocks
}

// Mutations caught: "Move a disk one level up" going back to a `cd` of its own followed by `sudo mkdir repo` and
// `sudo find . ... -exec mv`, which moved the home directory of a sudo user away; the `sh -ec` of it losing its -e, so that a
// refused `cd` inside goes on to the move; any page getting a block of the same shape; the `&&` before the `rm` of the offline
// keys taken out, which deletes them after a copy that did not match.
func TestTechDocsBlocksDoNotRunOnAfterAFailedStep(t *testing.T) {
	// The check itself, on blocks it must refuse and blocks it must let pass: a check that finds nothing would pass every page.
	for _, refused := range []string{
		"cd /var/backups/ctrlz\nsudo mkdir repo",
		"cd /var/backups/ctrlz\nsudo chown --reference=. repo",
		"cd /var/backups/ctrlz &&\nls\nsudo cp secrets.txt /tmp/",
		"sudo find . -mindepth 1 -maxdepth 1 ! -name repo -exec mv -t repo {} +",
		"sudo sh -c 'cd /var/backups/ctrlz\nfind . -exec mv -t repo {} +'",
		"cd /var/backups/ctrlz; rm -r repo",
		"cd /var/backups/ctrlz || true\nsudo find . -delete",
		"cmp a b\nrm root-1.key",
		"find . -name x -exec rm {} +",
		"cd /opt/ctrlz\nsudo docker compose -f docker-compose.yml up -d",
		"sudo sh -c 'cd /var/backups/ctrlz\nchown -R x:y .'",
		"sudo bash -c 'cd /d; rm -r repo'",
		"sudo sh -ec 'cd /d'; rm -r repo",
		"(cd /d\nsudo cp secrets.txt /tmp/)",
	} {
		if len(unsafeLines(strings.Split(refused, "\n"))) == 0 {
			t.Errorf("the check lets this block pass:\n%s", refused)
		}
	}
	for _, passes := range []string{
		"sudo mount /d &&\nsudo sh -ec 'cd /d\nmkdir -p repo\nfind . -mindepth 1 ! -name repo -exec mv -t repo {} +' &&\nsudo systemctl start x.timer",
		"cmp a b &&\nrm a b && echo deleted",
		"f() { (cd /opt/x && sudo docker compose -f docker-compose.yml ps); }",
		"cd /opt/x &&\nsudo docker compose -f docker-compose.yml ps",
		"sudo mv -T /var/a /var/b\nsudo ./ctrlz-host backup status",
		"rm ~/old.txt\nshred -u /dev/shm/id",
		"docker volume rm x\nsudo docker compose -p ctrlz rm -f worker",
		"sudo sh -ec 'cd /d; rm -r repo'",
		"sudo bash -ec 'cd /d\nrm -r repo'",
		"sudo sh -e -c 'cd /d\nchown -R x:y .'",
		"(cd /opt/x && ls)\nsudo cp file.txt /tmp/",
	} {
		if got := unsafeLines(strings.Split(passes, "\n")); len(got) != 0 {
			t.Errorf("the check refuses this block:\n%s\n%s", passes, strings.Join(got, "\n"))
		}
	}

	root := repoRoot(t)
	pages, err := filepath.Glob(filepath.Join(root, "content", "*", "*", "*.mdx"))
	if err != nil {
		t.Fatal(err)
	}
	blocks := 0
	for _, page := range pages {
		b, err := os.ReadFile(page)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.ToSlash(strings.TrimPrefix(page, root))
		for _, block := range fencedBlocks(string(b)) {
			blocks++
			for _, why := range unsafeLines(block) {
				t.Errorf("%s: %s", name, why)
			}
		}
	}
	if blocks < 100 {
		t.Fatalf("only %d code blocks found in the guides: the scan no longer reads them", blocks)
	}
	// The move of a disk is one chain from the mount to the timers: a mount that failed moves nothing, and the timers start only
	// when all of it worked.
	for _, lang := range []string{"en", "fa"} {
		disk := pageSection(t, lang, "backup", "how") + pageSection(t, lang, "backup", "keygen")
		wantAll(t, lang+" backup, move a disk one level up", disk,
			"|| sudo mount /var/backups/ctrlz &&\nsudo sh -ec 'cd /var/backups/ctrlz\n",
			"-exec mv -t repo {} +' &&\nsudo systemctl start ctrlz-backup-wal.timer")
		// The data directory is moved aside only once PostgreSQL is down and the last segments are saved.
		wantAll(t, lang+" restore, a point in time without a working database", pageSection(t, lang, "restore", "two-steps"),
			"pg-stop &&\n   sudo ctrlz backup run wal &&\n   sudo mv -T ")
	}
}

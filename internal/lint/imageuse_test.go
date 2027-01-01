package lint_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// The other half of rule images-are-pinned (round 16, admin-r16-18): where an image is USED, as opposed to where
// a reference is written. The first version judged the references the Compose file names and the places that
// repeat one of them, so an image that Compose does not run (`redis.Run(ctx, "redis:7")`,
// `docker run alpine:3.20`, a `var img = "alpine:3.20"` behind `Image: img`) was invisible: the lint could only
// find a second copy of something it already knew.
//
// What it judges is an allow list, not a list of images:
//
//  1. In Go, every call of Run or GenericContainer of a testcontainers package takes its image from an
//     allowed expression, and so does every `Image:` field of a composite literal and every assignment to a
//     field named Image. An allowed expression is a call of deploy.Image with a string literal (the one
//     construction that reads the reference out of the Compose file), a call of a function that has no
//     parameters and returns an allowed expression (testpg.DefaultImage, testvalkey.Image: found by reading
//     the bodies, to a fixpoint), or an identifier all of whose assignments in the function (or the file's
//     package-level variables) are allowed. A string literal, a concatenation, a parameter, an environment
//     read or anything else is refused.
//  2. In a script, every `docker run`, `docker create` and `docker pull` (also `docker container ...` and
//     `docker image pull`) names its image as a variable (`"$image"`, which the scripts read from the Compose
//     file or from CTRLZ_IMAGE) or as a pinned reference. The image word is the first word that is not a flag
//     or a flag's value; the flags that take a value are on dockerValueFlags, and an unknown flag followed by a
//     word makes that word the image, which fails closed.
//  3. In a YAML file other than the Compose file, every `image:` and `container:` value is pinned or a variable.
//
// What it does not judge: an image a Go test passes to the docker command line (its arguments are built in
// slices that grow by append, where the position of the image is not in the source), an image read from a
// variable that is not assigned in the same function, and any file this walk does not read (a workflow outside
// the repository, a markdown file, mutants.yaml).

// testcontainersCalls are the functions of a testcontainers package that start a container from an image.
var testcontainersCalls = map[string]bool{"Run": true, "GenericContainer": true}

// goImageIndex is what the Go judge reads of the whole tree before it judges one file: the functions that
// have no parameters and return an allowed image expression.
type goImageIndex struct{ wrappers map[string]bool }

type goFile struct {
	ast     *ast.File
	imports map[string]string // local name -> import path
	pkgVars map[string][]ast.Expr
}

func parseGoFile(path, src string) (*goFile, error) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		return nil, err
	}
	gf := &goFile{ast: f, imports: map[string]string{}, pkgVars: map[string][]ast.Expr{}}
	for _, im := range f.Imports {
		p, _ := strconv.Unquote(im.Path.Value)
		name := filepath.Base(p)
		if im.Name != nil {
			name = im.Name.Name
		}
		gf.imports[name] = p
	}
	for _, d := range f.Decls {
		if gd, ok := d.(*ast.GenDecl); ok && (gd.Tok == token.VAR || gd.Tok == token.CONST) {
			for _, sp := range gd.Specs {
				vs := sp.(*ast.ValueSpec)
				for i, n := range vs.Names {
					if i < len(vs.Values) {
						gf.pkgVars[n.Name] = append(gf.pkgVars[n.Name], vs.Values[i])
					}
				}
			}
		}
	}
	return gf, nil
}

// assignmentsOf collects every value assigned to a plain identifier in a function body.
func assignmentsOf(body ast.Node) map[string][]ast.Expr {
	env := map[string][]ast.Expr{}
	ast.Inspect(body, func(n ast.Node) bool {
		switch x := n.(type) {
		case *ast.AssignStmt:
			if len(x.Lhs) == len(x.Rhs) {
				for i, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						env[id.Name] = append(env[id.Name], x.Rhs[i])
					}
				}
			} else {
				// A multi-value assignment (a, err := f()): the value is not an image expression.
				for _, l := range x.Lhs {
					if id, ok := l.(*ast.Ident); ok {
						env[id.Name] = append(env[id.Name], &ast.BadExpr{})
					}
				}
			}
		case *ast.ValueSpec:
			for i, nm := range x.Names {
				if i < len(x.Values) {
					env[nm.Name] = append(env[nm.Name], x.Values[i])
				} else {
					env[nm.Name] = append(env[nm.Name], &ast.BadExpr{})
				}
			}
		}
		return true
	})
	return env
}

func (idx *goImageIndex) allowed(e ast.Expr, gf *goFile, env map[string][]ast.Expr, seen map[string]bool) bool {
	switch x := e.(type) {
	case *ast.ParenExpr:
		return idx.allowed(x.X, gf, env, seen)
	case *ast.CallExpr:
		switch fn := x.Fun.(type) {
		case *ast.SelectorExpr:
			if id, ok := fn.X.(*ast.Ident); ok && gf.imports[id.Name] == module+"/deploy" && fn.Sel.Name == "Image" {
				lit, isLit := ast.Expr(nil), false
				if len(x.Args) == 1 {
					lit = x.Args[0]
					bl, ok := lit.(*ast.BasicLit)
					isLit = ok && bl.Kind == token.STRING
				}
				return isLit
			}
			return len(x.Args) == 0 && idx.wrappers[fn.Sel.Name]
		case *ast.Ident:
			return len(x.Args) == 0 && idx.wrappers[fn.Name]
		}
	case *ast.Ident:
		if seen[x.Name] {
			return false
		}
		vals := env[x.Name]
		if len(vals) == 0 {
			vals = gf.pkgVars[x.Name]
		}
		if len(vals) == 0 {
			return false
		}
		seen[x.Name] = true
		defer delete(seen, x.Name)
		for _, v := range vals {
			if !idx.allowed(v, gf, env, seen) {
				return false
			}
		}
		return true
	}
	return false
}

// buildGoImageIndex finds the wrapper functions of every Go file to a fixpoint.
func buildGoImageIndex(files map[string]string) *goImageIndex {
	idx := &goImageIndex{wrappers: map[string]bool{}}
	parsed := map[string]*goFile{}
	for path, src := range files {
		if gf, err := parseGoFile(path, src); err == nil {
			parsed[path] = gf
		}
	}
	for changed := true; changed; {
		changed = false
		for _, gf := range parsed {
			for _, d := range gf.ast.Decls {
				fd, ok := d.(*ast.FuncDecl)
				if !ok || fd.Body == nil || idx.wrappers[fd.Name.Name] || fd.Type.Params.NumFields() != 0 || len(fd.Body.List) != 1 {
					continue
				}
				ret, ok := fd.Body.List[0].(*ast.ReturnStmt)
				if !ok || len(ret.Results) != 1 {
					continue
				}
				if idx.allowed(ret.Results[0], gf, nil, map[string]bool{}) {
					idx.wrappers[fd.Name.Name] = true
					changed = true
				}
			}
		}
	}
	return idx
}

// goImageProblems judges the uses of an image in one Go file (rule point 1).
func goImageProblems(path, src string, idx *goImageIndex) []string {
	gf, err := parseGoFile(path, src)
	if err != nil {
		return []string{path + ": " + err.Error()}
	}
	var out []string
	check := func(where string, e ast.Expr, env map[string][]ast.Expr) {
		if !idx.allowed(e, gf, env, map[string]bool{}) {
			out = append(out, path+": "+where+" does not read its image through deploy.Image (a literal, a parameter or another expression names a reference of its own)")
		}
	}
	judge := func(n ast.Node, env map[string][]ast.Expr) {
		ast.Inspect(n, func(m ast.Node) bool {
			switch x := m.(type) {
			case *ast.CallExpr:
				if sel, ok := x.Fun.(*ast.SelectorExpr); ok && testcontainersCalls[sel.Sel.Name] {
					if id, ok := sel.X.(*ast.Ident); ok && strings.HasPrefix(gf.imports[id.Name], "github.com/testcontainers/testcontainers-go") &&
						sel.Sel.Name == "Run" && len(x.Args) >= 2 {
						check("a call of "+id.Name+".Run", x.Args[1], env)
					}
				}
			case *ast.KeyValueExpr:
				if k, ok := x.Key.(*ast.Ident); ok && k.Name == "Image" {
					check("an Image field", x.Value, env)
				}
			case *ast.AssignStmt:
				if len(x.Lhs) == len(x.Rhs) {
					for i, l := range x.Lhs {
						if s, ok := l.(*ast.SelectorExpr); ok && s.Sel.Name == "Image" {
							check("an assignment to an Image field", x.Rhs[i], env)
						}
					}
				}
			}
			return true
		})
	}
	for _, d := range gf.ast.Decls {
		switch dd := d.(type) {
		case *ast.FuncDecl:
			if dd.Body != nil {
				judge(dd.Body, assignmentsOf(dd.Body))
			}
		case *ast.GenDecl:
			judge(dd, nil)
		}
	}
	sort.Strings(out)
	return out
}

// dockerValueFlags are the flags of `docker run|create|pull` that take their value as the next word. A flag
// that is not here and not written as --flag=value ends the flag list's meaning: the next word is read as the
// image, so a flag nobody listed fails closed.
var dockerValueFlags = map[string]bool{
	"name": true, "network": true, "net": true, "user": true, "u": true, "entrypoint": true, "v": true, "volume": true,
	"e": true, "env": true, "env-file": true, "p": true, "publish": true, "tmpfs": true, "cap-add": true, "cap-drop": true,
	"workdir": true, "w": true, "mount": true, "label": true, "l": true, "memory": true, "m": true, "cpus": true,
	"pids-limit": true, "restart": true, "security-opt": true, "hostname": true, "h": true, "add-host": true, "dns": true,
	"platform": true, "pull": true, "log-driver": true, "log-opt": true, "ip": true, "ip6": true, "shm-size": true,
	"ulimit": true, "stop-timeout": true, "stop-signal": true, "health-cmd": true, "health-interval": true,
	"health-retries": true, "health-timeout": true, "health-start-period": true, "network-alias": true, "cidfile": true,
	"device": true, "group-add": true, "ipc": true, "pid": true, "uts": true, "userns": true, "cgroup-parent": true,
	"sysctl": true, "expose": true, "annotation": true, "attach": true, "a": true, "cpu-shares": true, "c": true,
	"memory-swap": true, "gpus": true, "runtime": true, "volumes-from": true, "link": true, "dns-search": true,
	"mac-address": true, "oom-score-adj": true, "cgroupns": true, "isolation": true,
}

// dockerGlobalValueFlags are the flags of the docker command itself, before its subcommand, that take their value as the next
// word (`docker --context x pull ...`, `docker -H unix:///run/docker.sock run ...`). Without them the value would be read as the
// subcommand, none of the run, create and pull checks would fire, and the line would pass whatever it fetched (CJ4-r3-s-SEC-R6-1).
// The boolean globals (--tls, --tlsverify, -D, --debug) are not here. A global flag nobody listed is skipped as a lone word, so
// this list has to be kept complete against `docker --help`; --flag=value needs no entry.
var dockerGlobalValueFlags = map[string]bool{
	"H": true, "host": true, "c": true, "context": true, "config": true, "l": true, "log-level": true,
	"tlscacert": true, "tlscert": true, "tlskey": true,
}

// dockerSubcommand finds the subcommand of a docker command in words[from:end]: the first word that is no flag and no global flag's
// value, with container and image as prefixes of the real one (`docker image pull`, `docker container run`). It returns the
// subcommand and the index of its word; the index is end when the words run out, and the subcommand may then be "container",
// "image" or "". One reader for dockerLineProblems and holdsDockerPull, so the stale check and the pull check cannot disagree.
func dockerSubcommand(words []envWord, from, end int) (string, int) {
	sub := ""
	j := from
	for ; j < end; j++ {
		w := unquote(words[j].text)
		if strings.HasPrefix(w, "-") {
			if sub == "" && !strings.Contains(w, "=") && dockerGlobalValueFlags[strings.TrimLeft(w, "-")] {
				j++
			}
			continue
		}
		if (w == "container" || w == "image") && sub == "" {
			sub = w
			continue
		}
		sub = w
		break
	}
	return sub, j
}

// pullAllowed is every `docker pull` a script may run, by file, with the image word it may pull. Both are the
// one placeholder image that the Compose file pins by digest (web-panel), pulled when a machine does not have
// it yet. A pull is the only command that fetches a reference by name on purpose, so it is an allow list and not
// a judgement of the image word: any other `docker pull`, of a variable as well, fails, because a variable that
// holds the Panel image would fetch docker.io/ctrlz/panel from whoever owns the namespace and hand it every
// secret of the stack (round 17 fix gate, admin-r17-16). scripts/release-images.sh pulls only the `pull REF TAG` lines that
// ctrlz-release prints for third-party images, each pinned by digest in the Compose file and announced to the owner; the
// images of this tree are `built` lines that it only inspects (p6-ops 9.2). scripts/release-debs.sh pulls the one Ubuntu image that apt runs
// in, pinned by digest in RELEASE_APT_IMAGE and announced to the owner (tools/release/announced.tsv) before the pull.
var pullAllowed = map[string]string{
	"scripts/compose-net-test.sh": "$bb",
	"scripts/compose-smoke.sh":    "$bb",
	// The third-party images of the lab release of the adopt job (p7-panel-convert 11): the same `pull` lines of the plan.
	"scripts/adoptlab/run.sh":   "$ref",
	"scripts/release-images.sh": "$ref",
	// The same `pull` lines of the plan of ctrlz-release, for the images of the upgrade smoke (T-354): pinned by digest in the Compose file.
	"scripts/compose-upgrade-smoke.sh": "$ref",
	// The CI overlay of the published tree (CJ2-r4-2). pull_pinned of distro.sh pulls the image of an install cell. The file
	// exists only in the published tree (the work tree has no .github at all, which is why pullAllowedStale lets its absence pass
	// there and nowhere else: once the walk reads any file under .github/, a missing distro.sh is stale). What makes the pull
	// sound is not a claim of this entry and not images.sh: images.sh runs after tree code (go-pin-check.sh, host-setup.sh as
	// root, go test of the package) has run in the same job and reads from the same checkout, so it is a check against a mistake
	// of the library and no proof against the tree. The guard that binds is cell_check, which proves that $image is
	// name:tag@sha256:<digest> before every pull (a bare name, or a tag alone, is refused there, so nothing is fetched by name;
	// distro.test.mjs holds its refusal cases). It checks the SHAPE of the reference and not which registry or name it names:
	// the workflow hands the image over from the written-out matrix of ci.yml (CTRLZ_DISTRO_IMAGE), and a file of the tree that
	// calls distro.sh with an image of its own is NOT covered by that (distro.sh is in the published tree, and any script or Go
	// test can run it; CJ4-r3-s-SEC-R6-2). Such a call would pull a digest-pinned name that the tree chose, from a runner that
	// holds no secret of the stack, so what it could reach is the CI job and not the machine that admin-r17-16 guards against
	// (a registry that answered with other bytes would hand over nothing); a reviewer of a change that names distro.sh outside
	// ci.yml has to read it for that, and this lint does not. The entry is the one word "$image" in the one file: a pull of any
	// other word, or in any other file of the overlay, still fails. The guard binds the ARGUMENT of the pull, and the command
	// only as far as the order of distro.sh takes it: cell_check, docker version and pull_pinned run before the first script of
	// the tree (go-pin-check.sh, host-setup.sh, the test), because setup-go leaves runner-writable directories at the front of
	// PATH and a tree script could put a docker there (CJ4-r2-s-CJ5-s-3; distro.test.mjs holds the order of the calls). Tree
	// code can still call docker after that, which adds no power on a runner without secrets. Nothing here checks that
	// cell_check runs before each pull_pinned call, or that the pull stays ahead of the tree's scripts: a later edit of
	// distro.sh has to be read for that.
	".github/ci/distro.sh":    "$image",
	"scripts/release-debs.sh": "$image",
}

// publishedOnlyPrefixes are the directories whose files exist in the published tree only, so that a pullAllowed entry under
// one cannot be read in the work tree. It is the whole of .github/ and not .github/ci/: the overlay is one unit that the
// snapshot adds, and the published tree always holds .github/workflows/ci.yml, which the walk reads, so "the walk saw nothing
// under .github/" tells the work tree from a published tree whatever the overlay's scripts are called or where they move to
// (CJ3-r2-s-3). It is a list of its own and not unreadPrefixes (gotree_test.go): that list answers "the Go-module lints do not
// parse this", and a prefix added there for that reason must not also excuse the absence of a pullAllowed entry. unreadRel does
// not serve this check and this check must not use it.
var publishedOnlyPrefixes = []string{".github/"}

// pullAllowedStale says whether a pullAllowed entry is stale: its file holds no docker pull command. A file the walk did not
// see is stale too, with one exception: an entry under a published-only directory when the walk saw no file of that directory
// at all, which means this is the work tree (the overlay is added when the snapshot is published) and the entry cannot be
// read. In the published tree the walk does read the overlay (the workflow, images.sh), so a distro.sh that was renamed,
// dropped or moved out of .github/ci/ is stale there and its entry has to go, or the next file of that name would pull with
// nobody having looked at it. A file that is present and holds no pull command is stale in both trees.
//
// "A pull command" is what dockerLineProblems judges as one (holdsDockerPull), not the substring "docker pull": distro.sh keeps
// that text in a comment, a quoted fail message and a quoted retry echo, and a text search would call the entry live after the
// real pull was removed (CJ3-r2-c-CJ3-r2-1).
func pullAllowedStale(path string, others map[string]string) bool {
	return pullAllowedStaleReason(path, others) != ""
}

// The two ways an entry goes stale, worded for whoever reads the red test. They differ in the repair: a file that is not in the
// published tree is a rename or a drop (or, when the snapshot was published with an overlay older than the entry, the overlay
// that is wrong and not the lint), and a file that is there without a pull is a pull that was removed. LO-3 of round 3: one
// message for both sent the reader to look for a pull in a file that was not there.
const (
	staleAbsentReason = "is not in the published tree"
	staleNoPullReason = "has no docker pull command any more"
)

// pullAllowedStaleRepair tells the reader of a red TestEveryImageIsPinnedByDigest what to do about a stale reason. An absent file has
// two causes with opposite repairs: the entry is stale (the file was renamed or dropped), or the snapshot was published with an overlay
// older than the entry and has no distro.sh at all, and removing the entry there only moves the failure to the next publish with the
// new overlay, which then fails the pull rule on distro.sh (CJ4-r3-c-CJ6-c-4). A file without a pull has one cause.
func pullAllowedStaleRepair(reason string) string {
	if reason == staleAbsentReason {
		return "remove the entry, or publish with an overlay that carries the file (a snapshot from a workspace older than ci-jobs2 has none)"
	}
	return "remove the entry"
}

// pullAllowedStaleReason is pullAllowedStale with its reason: "" when the entry is live, else one of the two messages above.
func pullAllowedStaleReason(path string, others map[string]string) string {
	text, seen := others[path]
	if !seen {
		for _, p := range publishedOnlyPrefixes {
			if strings.HasPrefix(path, p) && !anyUnder(others, p) {
				return ""
			}
		}
		return staleAbsentReason
	}
	if !holdsDockerPull(text) {
		return staleNoPullReason
	}
	return ""
}

// holdsDockerPull says whether a shell text runs `docker pull` (or `docker image pull`) as a command: it reads the logical
// lines the way dockerImageProblems does, skips comments, splits each into words with shellWords and finds a word that names
// docker, so a comment and a message in quotes (the fail and retry lines of distro.sh) that mention the words do not count. It
// looks at every word and not at the first of a command, as dockerLineProblems does, so a pull behind `until`, `if`, `!` or
// inside $(...) counts too. The same rule means an UNQUOTED echo (`echo docker pull failed`) is read as a pull here, exactly as
// the pull check itself would read it in any other file (CJ4-r2-c-F3): the claim is about quoted messages only, and a script
// whose words must not count has to quote them. The price is a stale entry that stays live while such an echo is all that is
// left of the pull; it hides no pull, because dockerLineProblems judges the same words and holds every unlisted file to the
// allow list.
func holdsDockerPull(text string) bool {
	_, _, joined := logicalLines(text)
	for _, ln := range joined {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if lineHoldsDockerPull(trim) {
			return true
		}
	}
	return false
}

func lineHoldsDockerPull(line string) bool {
	words := shellWords(line)
	for i := range words {
		if words[i].sep {
			continue
		}
		for _, inner := range innerCommands(words[i].text) {
			if lineHoldsDockerPull(inner) {
				return true
			}
		}
		if baseName(unquote(words[i].text)) != "docker" {
			continue
		}
		// The subcommand as dockerLineProblems reads it: the first word that is no flag, with container and image as
		// prefixes of the real one.
		end := i + 1
		for end < len(words) && !words[end].sep {
			end++
		}
		if sub, _ := dockerSubcommand(words, i+1, end); sub == "pull" {
			return true
		}
	}
	return false
}

// anyUnder says whether the walk saw a file under the directory prefix (which ends with a slash).
func anyUnder(others map[string]string, prefix string) bool {
	for p := range others {
		if strings.HasPrefix(p, prefix) {
			return true
		}
	}
	return false
}

// composeSubcommands are the `docker compose` subcommands a script may run. `pull` and `build` are not on it:
// they fetch images by name whatever the services say about their policy, and `up`, `run` and `create` take
// the policy from the Compose file (pull_policy: never for the Panel image) unless a --pull flag overrides it,
// which dockerLineProblems judges on every docker command. An allow list, so a subcommand this lint has not
// heard of fails.
var composeSubcommands = map[string]bool{
	"up": true, "down": true, "run": true, "exec": true, "ps": true, "logs": true, "config": true, "stop": true, "pause": true,
	"start": true, "restart": true, "rm": true, "kill": true, "cp": true, "port": true, "top": true, "images": true,
	"version": true, "create": true,
}

// composeValueFlags are the global flags of `docker compose` that take a value as the next word. An unknown flag
// followed by a word makes that word the subcommand, which is not on the list, so the line fails.
var composeValueFlags = map[string]bool{
	"p": true, "project-name": true, "f": true, "file": true, "env-file": true, "profile": true,
	"project-directory": true, "ansi": true, "parallel": true,
}

// dockerCtx is what one script text says about its own shell functions.
type dockerCtx struct {
	wrappers map[string]bool // functions whose body runs docker compose: a call of one is a docker compose
	flagVars map[string]bool // variables that hold only `-f <file>` pairs (composeFlagsVar)
	// fixed are the functions whose every docker compose command names its subcommand itself (fixedComposeSubcommand), by that
	// subcommand: the caller's words come after it.
	fixed     map[string]string
	inWrapper bool // the line is inside the body of such a function, where "$@" is the caller's words
}

// shellFuncStart takes an indented definition too: ci-web.sh defines its wrappers inside an `if`, and a definition
// the lint did not see would leave the "$@" of its body to look like a subcommand nobody judged.
var shellFuncStart = regexp.MustCompile(`^\s*([A-Za-z_][A-Za-z0-9_]*)\(\)\s*\{`)

// composeFlagsVar matches the assignment of a variable that holds only `-f <file>` pairs, the way ci-web.sh names
// its Compose files once: `$files` in the place of the global flags is those flags and not a subcommand. A variable
// that holds anything else (a subcommand, a flag of another meaning) is not matched, so it still fails.
var composeFlagsVar = regexp.MustCompile("(?m)^\\s*([A-Za-z_][A-Za-z0-9_]*)=\"(-f [^\\s\"$`]+(?: -f [^\\s\"$`]+)*)\"\\s*$")

// composeFlagVars returns the variables that the script assigns nothing but `-f <file>` pairs. A name counts only when
// every assignment of it in the text is such a pair line: a second `files="$files pull"` or `files+=" pull"` or
// `files=$(...)` takes it out, so `$files` is then read as the word it can hold and the subcommand behind it is judged.
// Assignments are counted by name wherever they stand in a line, so one after `;` or `then` is seen too. Counting more
// than the shell assigns only makes the lint stricter. Only the forms NAME= and NAME+= are counted: `for NAME in`, `read NAME`,
// `printf -v NAME` and `${NAME:=` assign the variable and are not seen, so a script that used one of them below its pair line
// would keep `$files` exempt (webi-r2-10). No script does; the backlog entry says what closing it needs.
func composeFlagVars(text string) map[string]bool {
	pairs := map[string]int{}
	for _, m := range composeFlagsVar.FindAllStringSubmatch(text, -1) {
		pairs[m[1]]++
	}
	out := map[string]bool{}
	for name, n := range pairs {
		assign := regexp.MustCompile(`(?:^|[^A-Za-z0-9_$])` + regexp.QuoteMeta(name) + `\+?=`)
		if len(assign.FindAllStringIndex(text, -1)) == n {
			out[name] = true
		}
	}
	return out
}

// manyWords stands for the subcommand of a compose command whose words before it can be more than the source shows: a flag's value
// that is all of the caller's words ($@) or an unquoted expansion splits, and the word the lint would read as the subcommand is then
// not the one compose reads. It is on no list, so the command fails.
const manyWords = "behind a word that can expand to several"

// composeSubcommandOf is the subcommand in words[from:end], the words after `docker compose`: the first one that is no
// global flag, no global flag's value and no variable of -f pairs; "" when the words run out, and manyWords when a word in
// front of it can split.
func composeSubcommandOf(words []envWord, from, end int, flagVars map[string]bool) string {
	for m := from; m < end; m++ {
		w := unquote(words[m].text)
		if flagVars[strings.Trim(w, "${}")] && strings.HasPrefix(w, "$") {
			continue // $files: the -f pairs of the script's own assignment
		}
		if strings.HasPrefix(w, "-") {
			if splitsIntoWords(words[m]) {
				return manyWords
			}
			if !strings.Contains(w, "=") && composeValueFlags[strings.TrimLeft(w, "-")] {
				m++
				if m < end && splitsIntoWords(words[m]) {
					return manyWords
				}
			}
			continue
		}
		return w
	}
	return ""
}

// splitsIntoWords says whether a word can become several words when the shell runs it: it forwards all of the positional
// parameters, or it holds an expansion that no quotes protect.
func splitsIntoWords(wd envWord) bool {
	return forwardsAllWords(wd) || unquotedExpansion(wd.text)
}

// unquotedExpansion says whether a raw shell word holds a $ or a backtick outside single and double quotes. A quote inside a
// `$(...)` of a quoted word does not close it, as shellWords reads it.
func unquotedExpansion(w string) bool {
	rs := []rune(w)
	for i := 0; i < len(rs); i++ {
		switch rs[i] {
		case '\x5c':
			i++
		case '\'':
			for i++; i < len(rs) && rs[i] != '\''; i++ {
			}
		case '"':
			depth := 0
			for i++; i < len(rs) && (rs[i] != '"' || depth > 0); i++ {
				switch {
				case rs[i] == '\x5c':
					i++
				case rs[i] == '$' && i+1 < len(rs) && rs[i+1] == '(':
					depth++
				case rs[i] == ')' && depth > 0:
					depth--
				}
			}
		case '$', '`':
			return true
		}
	}
	return false
}

// fixedComposeSubcommand is the subcommand of a function body whose every docker compose command names an allowed one
// itself (run_oneoff of host-compose.sh: `docker compose ... run --rm ... "$@"`). The caller's words of such a function
// stand after the subcommand, so they are a service and its command and not a subcommand. "" when any command of the body
// leaves it to the caller or names one that is not allowed, or when none can be read: the function is then judged as
// docker compose itself.
func fixedComposeSubcommand(body string, flagVars map[string]bool) string {
	fixed, open := "", false
	var read func(line string)
	read = func(line string) {
		words := shellWords(line)
		for i := range words {
			if words[i].sep {
				continue
			}
			for _, inner := range innerCommands(words[i].text) {
				read(inner)
			}
			head := baseName(unquote(words[i].text))
			if head != "docker" && head != "docker-compose" {
				continue
			}
			end := i + 1
			for end < len(words) && !words[end].sep {
				end++
			}
			from := i + 1
			if head == "docker" {
				sub, j := dockerSubcommand(words, i+1, end)
				if sub != "compose" {
					continue
				}
				from = j + 1
			}
			if csub := composeSubcommandOf(words, from, end, flagVars); composeSubcommands[csub] {
				fixed = csub
			} else {
				open = true
			}
		}
	}
	_, _, joined := logicalLines(body)
	for _, ln := range joined {
		if trim := strings.TrimSpace(ln); trim != "" && !strings.HasPrefix(trim, "#") {
			read(trim)
		}
	}
	if open {
		return ""
	}
	return fixed
}

// dockerWrappers finds the shell functions of a text that run docker compose, and the physical lines of their
// bodies. Derived from the text and not from the name `dc`, so a wrapper called anything is judged as the
// command it stands for. A function that names the subcommand itself is returned in fixed and not in names.
func dockerWrappers(text string, flagVars map[string]bool) (names map[string]bool, fixed map[string]string, lines map[int]bool) {
	names, fixed, lines = map[string]bool{}, map[string]string{}, map[int]bool{}
	phys := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	read := map[string]int{} // the definitions of a name that have its fixed subcommand
	for s := 0; s < len(phys); s++ {
		m := shellFuncStart.FindStringSubmatch(phys[s])
		if m == nil {
			continue
		}
		e := s
		if !strings.HasSuffix(strings.TrimSpace(phys[s]), "}") {
			for e = s + 1; e < len(phys) && strings.TrimSpace(phys[e]) != "}"; e++ {
			}
		}
		body := strings.Join(phys[s:min(e+1, len(phys))], "\n")
		// A wrapper passes its caller's words on. A function that runs a fixed compose command (ci-web.sh's
		// cleanup, which a trap calls with no words) takes none, so a call of it is not a compose command.
		passes := strings.Contains(body, "$@") || strings.Contains(body, "$*")
		if passes && (strings.Contains(body, "docker compose") || strings.Contains(body, "docker-compose")) {
			if sub := fixedComposeSubcommand(strings.Join(phys[s+1:min(e+1, len(phys))], "\n"), flagVars); sub != "" {
				if fixed[m[1]] == "" || fixed[m[1]] == sub {
					read[m[1]]++
				}
				fixed[m[1]] = sub
				continue
			}
			names[m[1]] = true
			for n := s; n <= e; n++ {
				lines[n+1] = true
			}
		}
	}
	// Which definition a call reaches is not in the source (one per branch of an `if`, a later one that replaces it), so a name is
	// fixed only when every definition of it in the text is, with the one subcommand. The definitions are counted by their shape
	// and not by the lines read above, so one that does not start its line counts too. Any other name with a fixed definition is
	// judged as docker compose itself.
	code := nonComment(text)
	for name := range fixed {
		defs := regexp.MustCompile(`(?:^|[^A-Za-z0-9_$])(?:` + name + `[ \t]*\([ \t]*\)|function[ \t]+` + name + `\b)`)
		if len(defs.FindAllString(code, -1)) != read[name] {
			delete(fixed, name)
			names[name] = true
		}
	}
	return names, fixed, lines
}

// wholeExpansion matches a word that is nothing but a variable, a positional parameter or a substitution: the command it becomes
// is not in the source. A path such as "$dir/x" is not one (`release-debs.sh docker --out "$IN/debs"` names no docker command).
var wholeExpansion = regexp.MustCompile(`^\$(\{.*\}|\(.*\)|[A-Za-z_][A-Za-z0-9_]*|[0-9@*#?])$`)

// dockerImageProblems judges every docker command of a shell text (rule point 2), also inside a command
// substitution: the image word of run, create and pull, the --pull flag of any command, the pull allow list and
// the docker compose subcommands. Whoever wrote the line, a variable is accepted as the image of a run or a
// create (the scripts read the reference out of the Compose file or take it from CTRLZ_IMAGE), and a literal has
// to be pinned.
func dockerImageProblems(path, text string) []string {
	var out []string
	flagVars := composeFlagVars(text)
	wrappers, fixed, wrapperLines := dockerWrappers(text, flagVars)
	nums, _, joined := logicalLines(text)
	for k, ln := range joined {
		trim := strings.TrimSpace(ln)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		ctx := dockerCtx{wrappers: wrappers, fixed: fixed, flagVars: flagVars, inWrapper: wrapperLines[nums[k]]}
		for _, p := range dockerLineProblems(path, trim, ctx) {
			out = append(out, path+":"+itoa(nums[k])+": "+p)
		}
	}
	return out
}

// pullFlagProblem judges the --pull flag in the words of one command: its value is never. A bare --pull (a
// boolean of `docker build`) is the value true, and so is any other word, so only the literal never passes.
//
// `docker build --pull=false` is the one other value: false is the default of a build and means "use the base image that
// is on this machine", where a run takes always, missing or never and refuses false. A build is judged by the first word
// that is no flag, so `docker compose build` is not let through by it (and compose build is not on the subcommand list).
func pullFlagProblem(words []envWord) string {
	isBuild := false
	for _, wd := range words {
		if w := unquote(wd.text); !strings.HasPrefix(w, "-") {
			isBuild = w == "build"
			break
		}
	}
	for m, wd := range words {
		w := unquote(wd.text)
		switch {
		case isBuild && w == "--pull=false":
		case w == "--pull":
			if m+1 >= len(words) || unquote(words[m+1].text) != "never" {
				return "--pull without the value never: a flag on the command line overrides pull_policy: never"
			}
		case strings.HasPrefix(w, "--pull="):
			if w != "--pull=never" {
				return "--pull with a value other than never: a flag on the command line overrides pull_policy: never"
			}
		}
	}
	return ""
}

// forwardsAllWords says whether a word expands to all the positional parameters ($@ or $*, also in braces).
func forwardsAllWords(wd envWord) bool {
	w := unquote(wd.text)
	for _, form := range []string{"$@", "$*", "${@", "${*"} {
		if strings.Contains(w, form) {
			return true
		}
	}
	return false
}

// fixedCallProblem judges the words a call hands to a function whose compose subcommand is fixed: none of them may bring a
// --pull the lint cannot see. A word that forwards all of the caller's words or splits can bring any flag, and a word that is
// wholly a variable ("$1", "$p") can be --pull=always. `run` and `exec` stop reading flags at the service, so there the words
// after it go to the container and are free; a flag's value may be a quoted variable, the flag's name and the service may not.
// "" when the words are fine.
func fixedCallProblem(sub string, words []envWord) string {
	if slices.ContainsFunc(words, forwardsAllWords) {
		return "forwards all of the words it was given, so a --pull among them would reach docker compose unjudged"
	}
	const unread = "hands docker compose a word the lint cannot read where a flag can stand, so a --pull in it would not be judged"
	for m := 0; m < len(words); m++ {
		if unquotedExpansion(words[m].text) {
			return unread
		}
		w := unquote(words[m].text)
		if strings.HasPrefix(w, "-") {
			flag, _, joined := strings.Cut(w, "=")
			if strings.Contains(flag, "$") {
				return unread
			}
			if !joined && dockerValueFlags[strings.TrimLeft(w, "-")] && m+1 < len(words) {
				m++
				if unquotedExpansion(words[m].text) {
					return unread
				}
			}
			continue
		}
		if strings.Contains(w, "$") {
			return unread
		}
		if sub == "run" || sub == "exec" {
			return "" // the service
		}
	}
	return ""
}

// dockerLineProblems judges one logical line of shell text.
func dockerLineProblems(path, line string, ctx dockerCtx) []string {
	var out []string
	words := shellWords(line)
	for i := 0; i < len(words); i++ {
		if words[i].sep {
			continue
		}
		for _, inner := range innerCommands(words[i].text) {
			out = append(out, dockerLineProblems(path, inner, ctx)...)
		}
		head := baseName(unquote(words[i].text))
		if sub := ctx.fixed[head]; sub != "" {
			// A call of a function that names the subcommand itself: its words cannot change the subcommand, but a
			// --pull among them would still override pull_policy. A call whose words the lint cannot read is refused: a
			// --pull can be among them, and the calls of a function that hands its own words on are not judged (it names no
			// docker compose).
			end := i + 1
			for end < len(words) && !words[end].sep {
				end++
			}
			if p := pullFlagProblem(append([]envWord{{text: sub}}, words[i+1:end]...)); p != "" {
				out = append(out, head+": "+p)
			}
			if p := fixedCallProblem(sub, words[i+1:end]); p != "" {
				out = append(out, head+": "+p)
			}
			continue
		}
		isWrapper := ctx.wrappers[head]
		if head != "docker" && head != "docker-compose" && !isWrapper {
			continue
		}
		end := i + 1
		for end < len(words) && !words[end].sep {
			end++
		}
		// `dc() { ... }` is the definition of the wrapper and not a call of it: the shell reader ends the command
		// at the parenthesis, so the name has no words after it (a bare call of the wrapper has none either, and
		// compose with no subcommand fetches nothing). The body is judged line by line like any other text.
		if isWrapper && end == i+1 {
			continue
		}
		if p := pullFlagProblem(words[i+1 : end]); p != "" {
			out = append(out, head+": "+p)
		}
		sub, j := dockerSubcommand(words, i+1, end)
		// `docker "$@"` or `docker $verb`: the subcommand is not in the source, and it may be pull. For docker-compose and a
		// wrapper the subcommand is read below, from the words after the name.
		if head == "docker" && !isWrapper && wholeExpansion.MatchString(sub) {
			out = append(out, "docker "+sub+": a docker subcommand the lint cannot read")
			continue
		}
		// docker compose, docker-compose and a wrapper function of one: the subcommand is the first word after
		// the global flags, and it must be on the allow list.
		if sub == "compose" || head == "docker-compose" || isWrapper {
			from := j + 1
			if head == "docker-compose" || isWrapper {
				from = i + 1
			}
			csub := composeSubcommandOf(words, from, end, ctx.flagVars)
			switch {
			case (csub == "$@" || csub == "$*") && ctx.inWrapper:
				// The body of a wrapper passes its caller's words on; the calls of the wrapper are judged.
			case !composeSubcommands[csub]:
				out = append(out, head+" "+csub+": a docker compose subcommand that is not on the list of those that cannot fetch an image by name")
			}
			continue
		}
		if j >= end || (sub != "run" && sub != "create" && sub != "pull") {
			continue
		}
		// The image word: the first word after the subcommand that is no flag and no flag's value.
		var image string
		found := false
		pullNever := false
		for m := j + 1; m < end; m++ {
			w := unquote(words[m].text)
			if strings.HasPrefix(w, "-") {
				name := strings.TrimLeft(w, "-")
				if name == "pull=never" {
					pullNever = true
				}
				if !strings.Contains(w, "=") && dockerValueFlags[name] {
					if name == "pull" && m+1 < end && unquote(words[m+1].text) == "never" {
						pullNever = true
					}
					m++
				}
				continue
			}
			image, found = w, true
			break
		}
		switch {
		case !found:
			out = append(out, "a docker "+sub+" with no image word the lint can read")
		case sub == "pull":
			// An allow list of whole commands (pullAllowed), not a judgement of the image word.
			if want, ok := pullAllowed[path]; !ok || want != image {
				out = append(out, "docker pull of "+image+" is not one of the pulls on the allow list (pullAllowed): a pull fetches the name from a registry")
			}
		case strings.HasPrefix(image, "$") || strings.Contains(image, "${"):
			// A variable: the scripts read the reference out of the Compose file or from CTRLZ_IMAGE. A run or a
			// create that could pull says so: the Panel image is a bare name that a registry resolves to
			// somebody else's, so no command that starts it may pull (admin-r17-4). The rule is on the shape of
			// the command and not on which variable holds which image, so a variable that is added later is
			// judged too; the third-party references the scripts use are on the machine already (the stack, or an
			// explicit pull of the pinned reference, which is a pull and not a run).
			if (sub == "run" || sub == "create") && !pullNever {
				out = append(out, "docker "+sub+" of "+image+" does not say --pull never: a bare image name would be fetched from a registry if it were missing")
			}
		case pinnedImageRe.MatchString(image):
			out = append(out, "docker "+sub+" names the pinned image "+image+" in a script: read it from the Compose file")
		default:
			out = append(out, "docker "+sub+" runs "+image+", which is not read from the Compose file (a tag moves; a bare name is latest)")
		}
	}
	return out
}

var yamlImageKey = regexp.MustCompile(`(?m)^[ \t]*(?:-[ \t]+)?(?:image|container)[ \t]*:[ \t]*['"]?([^\s'"#]+)`)

// yamlImageProblems judges the `image:` and `container:` values of a YAML file other than the Compose file
// (rule point 3): pinned, or a variable.
func yamlImageProblems(path, text string) []string {
	var out []string
	for _, m := range yamlImageKey.FindAllStringSubmatch(nonComment(text), -1) {
		v := m[1]
		if strings.Contains(v, "$") || pinnedImageRe.MatchString(v) {
			continue
		}
		out = append(out, path+": image "+v+" is not pinned by tag and sha256 digest")
	}
	return out
}

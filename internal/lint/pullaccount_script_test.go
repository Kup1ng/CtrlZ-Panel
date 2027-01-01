package lint_test

import (
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The account of the off-site copy (p7-admin-ops 9.5) is a login for another machine. No user namespace maps the containers of the stack apart from the
// host, so an account with the number of one of them is to the kernel the same user as its processes. `useradd --system` takes the highest free number,
// which on a fresh server is 999, the number of Postgres and Valkey: the cleanup of the real test then ran `pkill -u ctrlz-pull` as root on a CI runner and
// killed the databases of the other test packages. Two tests hold the rule: one runs the script against stand-ins of the account tools, and one holds the
// numbers that the script refuses to every number that the stack names.

// stackIDs is the list `stack_ids` of host-backup.sh.
func stackIDs(t *testing.T) []int {
	t.Helper()
	src := slurp(t, filepath.Join(repoRoot(t), "scripts", "host-backup.sh"))
	m := regexp.MustCompile(`(?m)^stack_ids='([0-9 ]+)'\r?$`).FindStringSubmatch(src)
	if m == nil {
		t.Fatal("scripts/host-backup.sh has no line stack_ids='...'")
	}
	var ids []int
	for _, w := range strings.Fields(m[1]) {
		n, err := strconv.Atoi(w)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, n)
	}
	return ids
}

// imageAccounts is, for each image that a service of a Compose file runs, the numbers that its processes run as and that its files belong to when the
// Compose file names none. They are read from the image's own definition, which no lint can open here, so an image that is not in this list fails:
// whoever adds one looks its accounts up and writes them here and, where they are new, into stack_ids.
func imageAccounts() map[string][]int {
	return map[string][]int{
		// The images of this repository: their Dockerfiles are read below as well.
		"ctrlz/panel": {65532}, "ctrlz/web-panel": {65532}, "ctrlz/web-admin": {65532},
		// The entrypoint starts as root and the server runs as postgres, 999 in the Debian image.
		"postgres":      {0, 999},
		"valkey/valkey": {999},
		// The entrypoint starts as root and the server runs as clickhouse, 101.
		"clickhouse/clickhouse-server": {0, 101},
		// Both run as root unless the Compose file says otherwise, and it does.
		"caddy": {0}, "busybox": {0},
	}
}

var (
	composeDefaultRe = regexp.MustCompile(`^\$\{[A-Z0-9_]+:-(.*)\}$`)
	mountOwnerRe     = regexp.MustCompile(`\b[ug]id=([0-9]+)`)
	scriptOwnerRe    = regexp.MustCompile(`(?:--user[ =]"?|\bchown (?:-R )?)([0-9]+)(?::([0-9]+))?`)
	dockerUserRe     = regexp.MustCompile(`(?m)^USER[ \t]+([^\s]+)`)
)

// imageName is the repository of an image reference, without its tag and digest.
func imageName(ref string) string {
	if m := composeDefaultRe.FindStringSubmatch(ref); m != nil {
		ref = m[1]
	}
	ref, _, _ = strings.Cut(ref, "@")
	if i := strings.LastIndex(ref, ":"); i > strings.LastIndex(ref, "/") {
		ref = ref[:i]
	}
	return ref
}

// stackAccountProblems judges files, by their path below the repository root, against ids: every number that a Compose service runs as, mounts with or
// takes from its image, and every number that a host script or a Dockerfile names, must be one of them.
func stackAccountProblems(ids []int, files map[string]string) []string {
	var out []string
	need := func(where, text string) {
		n, err := strconv.Atoi(text)
		switch {
		case err != nil:
			out = append(out, where+" names the account "+strconv.Quote(text)+", which is not a number this lint can judge")
		case !slices.Contains(ids, n):
			out = append(out, where+" uses the number "+text+", which is not in stack_ids of scripts/host-backup.sh: the pull account could be given it")
		}
	}
	paths := make([]string, 0, len(files))
	for p := range files {
		paths = append(paths, p)
	}
	slices.Sort(paths)
	for _, p := range paths {
		text := files[p]
		switch {
		case strings.HasSuffix(p, ".yml"):
			var doc map[string]any
			if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
				out = append(out, p+": "+err.Error())
				continue
			}
			services := composeMap(doc["services"])
			names := make([]string, 0, len(services))
			for name := range services {
				names = append(names, name)
			}
			slices.Sort(names)
			for _, name := range names {
				s, where := composeMap(services[name]), p+" service "+name
				if user, ok := s["user"].(string); ok {
					for _, part := range strings.Split(user, ":") {
						need(where, part)
					}
				}
				groups, _ := composeStrings(s["group_add"])
				for _, g := range groups {
					need(where, g)
				}
				tmpfs, ok := composeStrings(s["tmpfs"])
				if one, single := s["tmpfs"].(string); !ok && single {
					tmpfs = []string{one}
				}
				for _, mount := range tmpfs {
					for _, m := range mountOwnerRe.FindAllStringSubmatch(mount, -1) {
						need(where, m[1])
					}
				}
				image, ok := s["image"].(string)
				if !ok {
					continue
				}
				accounts, known := imageAccounts()[imageName(image)]
				if !known {
					out = append(out, where+" runs "+imageName(image)+", whose accounts this lint does not know: add them to imageAccounts and to stack_ids")
					continue
				}
				for _, n := range accounts {
					need(where+" (the image "+imageName(image)+")", strconv.Itoa(n))
				}
			}
		case strings.HasSuffix(p, "Dockerfile"):
			for _, m := range dockerUserRe.FindAllStringSubmatch(text, -1) {
				for _, part := range strings.Split(m[1], ":") {
					need(p, part)
				}
			}
		default:
			for _, line := range strings.Split(text, "\n") {
				if strings.HasPrefix(strings.TrimSpace(line), "#") {
					continue
				}
				for _, m := range scriptOwnerRe.FindAllStringSubmatch(line, -1) {
					need(p, m[1])
					if m[2] != "" {
						need(p, m[2])
					}
				}
				for _, m := range mountOwnerRe.FindAllStringSubmatch(line, -1) {
					need(p, m[1])
				}
			}
		}
	}
	return out
}

func TestThePullAccountNumbersCoverTheStack(t *testing.T) {
	root := repoRoot(t)
	files := map[string]string{}
	for _, glob := range []string{"deploy/compose/*.yml", "deploy/docker/*Dockerfile", "scripts/host-*.sh", "deploy/host/ctrlz-*"} {
		found, err := filepath.Glob(filepath.Join(root, filepath.FromSlash(glob)))
		if err != nil || len(found) == 0 {
			t.Fatalf("%s matches nothing (%v)", glob, err)
		}
		for _, f := range found {
			rel, err := filepath.Rel(root, f)
			if err != nil {
				t.Fatal(err)
			}
			files[filepath.ToSlash(rel)] = slurp(t, f)
		}
	}
	for _, f := range []string{"deploy/compose/docker-compose.yml", "scripts/host-backup.sh", "scripts/host-rehearsal.sh", "deploy/docker/Dockerfile"} {
		if _, ok := files[f]; !ok {
			t.Errorf("%s was not read", f)
		}
	}
	for _, p := range stackAccountProblems(stackIDs(t), files) {
		t.Error(p)
	}
}

func TestThePullAccountNumbersLintCanFail(t *testing.T) {
	ids := []int{0, 999}
	for name, c := range map[string]struct{ path, text string }{
		"a service's user":      {"x.yml", "services:\n  a:\n    user: \"999:1234\"\n"},
		"a tmpfs owner":         {"x.yml", "services:\n  a:\n    tmpfs: [\"/tmp:mode=0700,uid=555\"]\n"},
		"a tmpfs of one string": {"x.yml", "services:\n  a:\n    tmpfs: \"/tmp:gid=555\"\n"},
		"an added group":        {"x.yml", "services:\n  a:\n    group_add: [\"44\"]\n"},
		"a user by name":        {"x.yml", "services:\n  a:\n    user: nobody\n"},
		"an unknown image":      {"x.yml", "services:\n  a:\n    image: redis\n"},
		"an image's account":    {"x.yml", "services:\n  a:\n    image: ${X:-clickhouse/clickhouse-server}\n"},
		"a script's chown":      {"s.sh", "chown 777:999 \"$d\"\n"},
		"a script's --user":     {"s.sh", "docker run --user 777 x\n"},
		"a Dockerfile's USER":   {"deploy/docker/x.Dockerfile", "FROM scratch\nUSER 4000:999\n"},
	} {
		got := stackAccountProblems(ids, map[string]string{c.path: c.text})
		if len(got) != 1 {
			t.Errorf("%s: %d problems, want one: %v", name, len(got), got)
		}
	}
	good := map[string]string{
		"x.yml": "services:\n  a:\n    user: \"999:999\"\n    image: postgres\n",
		"s.sh":  "# chown 777:777 in a comment\nchown 999:999 x\ndocker run --user \"$(id -u)\" y\n",
	}
	if got := stackAccountProblems(ids, good); len(got) != 0 {
		t.Errorf("numbers of the list were reported: %v", got)
	}
}

// accountTools are stand-ins of the tools that the two verbs of the pull account call, over a passwd and a group file of the test's own. useradd and
// groupadd choose the highest free number from 999 down when none is named, as shadow does for a system account, and usermod refuses a new number while
// STUB_BUSY says that the account has a process.
func accountTools() map[string]string {
	const head = "#!/bin/sh\necho \"$(basename \"$0\") $*\" >> \"$STUB_CALLS\"\n"
	const free = "highest() { n=999; while getent \"$1\" \"$n\" >/dev/null; do n=$((n - 1)); done; echo \"$n\"; }\n"
	const rewrite = "rewrite() { f=$1; shift; awk -F: -v OFS=: \"$@\" \"$f\" > \"$f.new\" && cat \"$f.new\" > \"$f\"; }\n"
	return map[string]string{
		// Shell builtins only, and STUB_FULL answers for every number of the range at once: the script asks getent for every number it passes over, and a
		// process costs a tenth of a second in a shell of Git for Windows.
		"getent": "#!/bin/sh\ncase \"$1\" in passwd) f=$STUB_PASSWD ;; group) f=$STUB_GROUP ;; *) exit 1 ;; esac\n" +
			"case \"$2\" in [6-8]??) [ \"${STUB_FULL:-}\" != 1 ] || exit 0 ;; esac\n" +
			"while IFS=: read -r name pass id rest; do\n" +
			"  if [ \"$name\" = \"$2\" ] || [ \"$id\" = \"$2\" ]; then echo \"$name:$pass:$id:$rest\"; exit 0; fi\n" +
			"done < \"$f\"\nexit 2\n",
		"groupadd": head + free + "gid=\nwhile [ $# -gt 1 ]; do case \"$1\" in --gid) gid=$2; shift 2 ;; --system) shift ;; *) exit 64 ;; esac; done\n" +
			"[ -n \"$gid\" ] || gid=$(highest group)\necho \"$1:x:$gid:\" >> \"$STUB_GROUP\"\n",
		"groupmod": head + rewrite + "[ $# -eq 3 ] && [ \"$1\" = --gid ] || exit 64\nold=$(getent group \"$3\" | cut -d: -f3)\n" +
			"rewrite \"$STUB_GROUP\" -v k=\"$3\" -v n=\"$2\" '$1 == k { $3 = n } { print }'\n" +
			"rewrite \"$STUB_PASSWD\" -v o=\"$old\" -v n=\"$2\" '$4 == o { $4 = n } { print }'\n",
		"useradd": head + free + "uid= gid= home= shell=\nwhile [ $# -gt 1 ]; do case \"$1\" in\n" +
			"  --system|--no-create-home) shift ;; --uid) uid=$2; shift 2 ;; --gid) gid=$2; shift 2 ;; --home-dir) home=$2; shift 2 ;;\n" +
			"  --shell) shell=$2; shift 2 ;; --password) shift 2 ;; *) exit 64 ;; esac; done\n" +
			"[ -n \"$uid\" ] || uid=$(highest passwd)\ncase \"$gid\" in *[!0-9]*) gid=$(getent group \"$gid\" | cut -d: -f3) ;; esac\n" +
			"echo \"$1:x:$uid:$gid::$home:$shell\" >> \"$STUB_PASSWD\"\n",
		"usermod": head + rewrite + "uid= gid= home= shell=\nwhile [ $# -gt 1 ]; do case \"$1\" in\n" +
			"  --uid) uid=$2; shift 2 ;; --gid) gid=$2; shift 2 ;; --home) home=$2; shift 2 ;; --shell) shell=$2; shift 2 ;;\n" +
			"  --password|--groups) shift 2 ;; *) exit 64 ;; esac; done\n" +
			"if [ -n \"$uid\" ] && [ \"${STUB_BUSY:-}\" = 1 ]; then echo \"usermod: user $1 is currently used by process 1\" >&2; exit 8; fi\n" +
			"case \"$gid\" in *[!0-9]*) gid=$(getent group \"$gid\" | cut -d: -f3) ;; esac\n" +
			"rewrite \"$STUB_PASSWD\" -v k=\"$1\" -v u=\"$uid\" -v g=\"$gid\" -v h=\"$home\" -v s=\"$shell\" " +
			"'$1 == k { if (u != \"\") $3 = u; if (g != \"\") $4 = g; if (h != \"\") $6 = h; if (s != \"\") $7 = s } { print }'\n" +
			"echo 'usermod: no changes'\n",
		"id":      "#!/bin/sh\n[ \"$1\" = -g ] || exit 64\nawk -F: -v k=\"$2\" '$1 == k { print $4; found = 1 } END { exit !found }' \"$STUB_PASSWD\"\n",
		"install": "#!/bin/sh\nexit 0\n",
		// The verbs name files below /var/lib/ctrlz-pull, which a machine that ran the real test may have: nothing there is touched.
		"rm":   "#!/bin/sh\nexit 0\n",
		"stat": "#!/bin/sh\necho 0\n",
	}
}

// TestThePullAccountNeverTakesANumberOfTheStack runs pull-account and pull-gid of host-backup.sh against the stand-ins.
//
// Mutations: useradd or groupadd without the number (999 on a fresh server); free_id that looks at one of the two databases only; an existing account
// whose number is left (the old account of 999); a number outside the stack's that is moved; a refused move that the verb passes over; the group
// moved or made before the user, so that a refusal leaves the two apart; pull-gid that prints a number of the stack; a message of the account tools on
// standard output.
func TestThePullAccountNeverTakesANumberOfTheStack(t *testing.T) {
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("no sh on PATH")
	}
	bin := t.TempDir()
	for name, body := range accountTools() {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.ToSlash(filepath.Join(repoRoot(t), "scripts", "host-backup.sh"))
	refused := stackIDs(t)

	type host struct{ passwd, group, calls string }
	newHost := func(passwd, group string) host {
		dir := t.TempDir()
		h := host{filepath.Join(dir, "passwd"), filepath.Join(dir, "group"), filepath.Join(dir, "calls")}
		for p, text := range map[string]string{h.passwd: "root:x:0:0::/root:/bin/bash\n" + passwd, h.group: "root:x:0:\n" + group, h.calls: ""} {
			if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return h
	}
	// run gives the verb's standard output, standard error and whether it ended well. The PATH is set inside the shell, since a shell of Git for
	// Windows puts its own directories first.
	run := func(h host, verb string, set ...string) (string, string, bool) {
		cmd := exec.Command(sh, "-c", `PATH="$(cd "$1" && pwd):$PATH"; export PATH; exec sh "$2" "$3"`, "sh", filepath.ToSlash(bin), script, verb)
		cmd.Env = append(os.Environ(), "STUB_PASSWD="+filepath.ToSlash(h.passwd), "STUB_GROUP="+filepath.ToSlash(h.group),
			"STUB_CALLS="+filepath.ToSlash(h.calls))
		cmd.Env = append(cmd.Env, set...)
		var stdout, stderr strings.Builder
		cmd.Stdout, cmd.Stderr = &stdout, &stderr
		err := cmd.Run()
		return stdout.String(), stderr.String(), err == nil
	}
	account := func(h host) (uid, gid int) {
		for _, line := range strings.Split(slurp(t, h.passwd), "\n") {
			if f := strings.Split(line, ":"); len(f) == 7 && f[0] == "ctrlz-pull" {
				uid, _ = strconv.Atoi(f[2])
				gid, _ = strconv.Atoi(f[3])
				return uid, gid
			}
		}
		return -1, -1
	}
	const home = "::/var/lib/ctrlz-pull:/bin/sh\n"
	for _, c := range []struct {
		name, passwd, group string
		uid, gid            int
		moved               bool // the account or its group was given another number
	}{
		{"a fresh server", "", "", 899, 899, false},
		{"numbers that another user and another group have", "a:x:899:899::/:/bin/sh\n", "b:x:898:\n", 897, 897, false},
		{"the account that an earlier release made", "ctrlz-pull:x:999:999" + home, "ctrlz-pull:x:999:\n", 899, 899, true},
		{"a group alone with a number of the stack", "", "ctrlz-pull:x:999:\n", 899, 899, true},
		{"a group of the stack's number and a good user", "ctrlz-pull:x:1001:101" + home, "ctrlz-pull:x:101:\n", 1001, 899, true},
		{"a user of the stack's number and a good group", "ctrlz-pull:x:65532:998" + home, "ctrlz-pull:x:998:\n", 998, 998, true},
		{"an account with other numbers is left as it is", "ctrlz-pull:x:997:996" + home, "ctrlz-pull:x:996:\n", 997, 996, false},
		{"a hand-made account", "ctrlz-pull:x:1001:1001" + home, "ctrlz-pull:x:1001:\n", 1001, 1001, false},
	} {
		h := newHost(c.passwd, c.group)
		for range 2 { // the second run changes nothing and answers the same
			out, errs, ok := run(h, "pull-account")
			uid, gid := account(h)
			if !ok || out != strconv.Itoa(c.gid)+"\n" || uid != c.uid || gid != c.gid {
				t.Errorf("%s: ok=%v, standard output %q, account %d:%d, want %d:%d; standard error %q", c.name, ok, out, uid, gid, c.uid, c.gid, errs)
			}
			if slices.Contains(refused, uid) || slices.Contains(refused, gid) {
				t.Errorf("%s: the account has a number of the stack: %d:%d", c.name, uid, gid)
			}
		}
		calls := slurp(t, h.calls)
		if moved := strings.Contains(calls, "groupmod ") || strings.Contains(calls, "usermod --uid "); moved != c.moved {
			t.Errorf("%s: moved=%v, want %v: %q", c.name, moved, c.moved, calls)
		}
		if out, errs, ok := run(h, "pull-gid"); !ok || out != strconv.Itoa(c.gid)+"\n" {
			t.Errorf("%s: pull-gid ok=%v %q %q", c.name, ok, out, errs)
		}
	}

	// A connected pull: usermod refuses, the verb fails and says what to do, and it ends no process. Nothing at all is changed: a group that had
	// moved without its user would leave the account outside the group of the repository, and every later pull refused.
	busy := newHost("ctrlz-pull:x:999:999"+home, "ctrlz-pull:x:999:\n")
	before := slurp(t, busy.passwd) + slurp(t, busy.group)
	out, errs, ok := run(busy, "pull-account", "STUB_BUSY=1")
	if ok || out != "" || !strings.Contains(errs, "run this command again") || !strings.Contains(errs, "loginctl terminate-user ctrlz-pull") {
		t.Errorf("an account that cannot be moved: ok=%v, standard output %q, %q", ok, out, errs)
	}
	if after := slurp(t, busy.passwd) + slurp(t, busy.group); after != before {
		t.Errorf("a refused move changed the account or its group: %q", after)
	}
	if calls := slurp(t, busy.calls); strings.Contains(calls, "groupmod ") || strings.Contains(calls, "groupadd ") {
		t.Errorf("a refused move reached the group: %q", calls)
	}

	// Every number of the range is taken (STUB_FULL): it says so and makes nothing.
	full := newHost("", "")
	out, errs, ok = run(full, "pull-account", "STUB_FULL=1")
	if uid, _ := account(full); ok || out != "" || uid != -1 || !strings.Contains(errs, "no number") || slurp(t, full.calls) != "" {
		t.Errorf("no free number: ok=%v, standard output %q, uid %d, %q, calls %q", ok, out, uid, errs, slurp(t, full.calls))
	}

	// pull-gid changes nothing, so it refuses a group that it would have to move, and says which command does.
	for _, gid := range []string{"999", "101"} {
		h := newHost("", "ctrlz-pull:x:"+gid+":\n")
		out, errs, ok := run(h, "pull-gid")
		if ok || out != "" || !strings.Contains(errs, "allow-pull") || slurp(t, h.calls) != "" {
			t.Errorf("pull-gid on a group of %s: ok=%v, %q, %q, calls %q", gid, ok, out, errs, slurp(t, h.calls))
		}
	}
	if out, errs, ok := run(newHost("", ""), "pull-gid"); ok || out != "" || !strings.Contains(errs, "no group") {
		t.Errorf("pull-gid with no group: ok=%v, %q, %q", ok, out, errs)
	}
	// A group with no account is what a pull-account that failed at useradd leaves, and `backup init` has to make the account then. Mutation:
	// pull-gid looks at the group alone, and the account is never made.
	if out, errs, ok := run(newHost("", "ctrlz-pull:x:899:\n"), "pull-gid"); ok || out != "" || !strings.Contains(errs, "no account") {
		t.Errorf("pull-gid with a group and no account: ok=%v, %q, %q", ok, out, errs)
	}
}

// killByUserRe is a command that ends every process of a user: pkill with -u, -U, -G or their long forms among its options, or killall -u.
var killByUserRe = regexp.MustCompile(`\b(?:pkill(?:[ \t]+-[\w=-]+)*?|killall(?:[ \t]+-[\w=-]+)*?)[ \t]+(?:-[uUG]|--(?:uid|euid|group|user))\b`)

// TestNothingEndsThePullAccountByItsNumber holds the scripts and the guides to the rule above: a command that selects processes by their user also
// reaches the processes of a container that has the same number, and an account from an earlier build may have the number of Postgres and Valkey
// until `backup allow-pull` moves it. The guides give that command to an operator who shuts out a stolen machine, so they end the account's sessions
// by their control group instead.
//
// Mutations: `pkill -u ctrlz-pull` back in a guide or a script; a guide that no longer says how to end a connected pull.
func TestNothingEndsThePullAccountByItsNumber(t *testing.T) {
	for cmd, want := range map[string]bool{
		"sudo pkill -u ctrlz-pull": true, "pkill -9 -U 999": true, "pkill --euid x": true, "killall -u ctrlz-pull": true,
		"pkill -f 'sleep 1000'": false, "loginctl terminate-user ctrlz-pull": false, "an operator's pkill": false,
	} {
		if killByUserRe.MatchString(cmd) != want {
			t.Errorf("%q: matched=%v, want %v", cmd, !want, want)
		}
	}
	root := repoRoot(t)
	for _, top := range []string{"scripts", "deploy", "content"} {
		err := filepath.WalkDir(filepath.Join(root, top), func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || (filepath.Ext(p) != ".sh" && filepath.Ext(p) != ".mdx") {
				return err
			}
			if found := killByUserRe.FindString(slurp(t, p)); found != "" {
				t.Errorf("%s: %q ends processes by the number of their user", p, found)
			}
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, lang := range []string{"en", "fa"} {
		p := filepath.Join(root, "content", lang, "tech", "backup.mdx")
		if !strings.Contains(slurp(t, p), "`sudo loginctl terminate-user ctrlz-pull`") {
			t.Errorf("%s does not say how to end a connected pull", p)
		}
	}
}

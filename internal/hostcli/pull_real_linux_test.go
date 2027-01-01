//go:build linux

package hostcli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/pull"
)

// realDirEnv names the scratch directory of TestTheOffSitePullRunsOnARealHost in the processes that run this binary as the tool.
const realDirEnv = "CTRLZ_PULLREAL_DIR"

// TestMain lets this test binary be the host tool: `go test` never passes `backup` as its first argument, and the unit that
// `backup pull --install` writes runs the tool by its path with that word first.
func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "backup" {
		env := Env{}
		if dir := os.Getenv(realDirEnv); dir != "" {
			env = realServerEnv(dir)
		}
		os.Exit(Run(context.Background(), os.Args[1:], env))
	}
	os.Exit(m.Run())
}

// realServerEnv is the server side of the test: the repository, the account and the gate at their real places, since the forced command
// and the script name them, and what belongs to a panel (the configuration, the queue, the release) below the scratch directory.
func realServerEnv(dir string) Env {
	p := backup.DefaultPaths()
	p.Ops, p.Conf = filepath.Join(dir, "ops"), filepath.Join(dir, "conf")
	p.WALArchive, p.Staging, p.CHBackups = filepath.Join(dir, "wal"), filepath.Join(dir, "staging"), filepath.Join(dir, "chbackups")
	p.SecretsDir, p.ComposeEnv, p.TrustDir = filepath.Join(dir, "secrets"), "", ""
	return Env{
		Backup:   BackupDeps{Paths: p, Script: filepath.Join(dir, "host-backup.sh")},
		LockPath: filepath.Join(dir, "lock"), RestorePath: filepath.Join(dir, "restore.json"),
	}
}

// TestTheOffSitePullRunsOnARealHost does what 9.5 describes with nothing faked between the two machines (T-353): `backup init` makes the
// account by the release's script, `allow-pull` writes its line, `pull --install` sets the timer up, and systemd runs the pull, which
// reaches the account through the host's own sshd, reads the repository through rrsync and acknowledges it through the gate. The two
// machines are one here, and the only stand-in is the answer of PostgreSQL to the system identifier.
//
// It makes a system account, writes under /var and /etc/systemd and starts sshd, so it runs only where CTRLZ_CI=1, on a machine with no
// panel, and re-runs itself under sudo there.
//
// Mutations it catches:
//   - a useradd or a directory the script gets wrong, or a `backup init` that makes no account;
//   - an account or a group with the number of a container of the stack, made so or left so (999, which useradd picks here, is Postgres in the
//     containers of the other tests of the run);
//   - a repository, or the directory above it, that the account cannot read: the server commands run under the umask 077 of a hardened
//     root shell, and the repository of an earlier init is made root's alone again before `allow-pull`;
//   - an authorized_keys or a gate that sshd or the account cannot read, or a line that sshd refuses;
//   - an rsync option that rrsync does not take, or a pull.sh that does not work against it;
//   - a home the account owns (it could move .ssh aside), or a key that reaches a shell or writes to the repository;
//   - a unit or a timer that systemd does not load, or a command line in it that the tool does not take;
//   - a restore that does not find the group on a real host, or that gives a disabled account its shell back.
func TestTheOffSitePullRunsOnARealHost(t *testing.T) {
	if os.Getenv("CTRLZ_CI") != "1" {
		t.Skip("makes a system account and starts sshd as root: runs where CTRLZ_CI=1, on a throwaway machine")
	}
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Fatal(err)
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if os.Geteuid() != 0 {
		if os.Getenv("CTRLZ_PULL_AS_ROOT") == "1" {
			t.Fatal("the run under sudo is not root")
		}
		out, err := exec.Command(sh, "-c", `exec sudo -n env CTRLZ_CI=1 CTRLZ_PULL_AS_ROOT=1 "$0" "$@"`, self,
			"-test.run=^"+t.Name()+"$", "-test.v", "-test.count=1", "-test.timeout=8m").CombinedOutput()
		for _, line := range strings.Split(strings.TrimRight(string(out), "\n"), "\n") {
			t.Log("as root| " + line)
		}
		if err != nil || !strings.Contains(string(out), "--- PASS: "+t.Name()) {
			t.Fatalf("the run as root did not pass: %v", err)
		}
		return
	}

	defaults := backup.DefaultPaths()
	install := pull.DefaultInstallPaths()
	service, timer := filepath.Join(install.UnitDir, pull.ServiceName), filepath.Join(install.UnitDir, pull.TimerName)
	for _, p := range []string{filepath.Dir(defaults.Repo), backup.DefaultPullHome, filepath.Dir(backup.DefaultGate), install.Tool, service, timer, install.PanelMarker} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s is there: this machine may hold a panel or a pull, and the test would remove it", p)
		}
	}
	if _, err := user.Lookup("ctrlz-pull"); err == nil {
		t.Fatal("an account ctrlz-pull exists already")
	}

	// The copy goes to a tmpfs: a pull stops below 20 percent free, which the runner's own disk may be.
	dir, err := os.MkdirTemp("/dev/shm", "ctrlzpull")
	if err != nil {
		t.Fatal(err)
	}
	// run is one shell command; its output is returned, and an error with it.
	run := func(env []string, script string, args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, sh, append([]string{"-c", script, "sh"}, args...)...)
		cmd.Env = append(os.Environ(), env...)
		var out, errb bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &errb
		err := cmd.Run()
		if errb.Len() > 0 {
			t.Log("stderr| " + errb.String())
		}
		return out.String(), err
	}
	must := func(script string, args ...string) string {
		t.Helper()
		out, err := run(nil, script, args...)
		if err != nil {
			t.Fatalf("%s %q: %v\n%s", script, args, err, out)
		}
		return out
	}
	// What is left of the account's logins is ended by the control group of its sessions (loginctl), and nothing is ever killed by its number: a
	// process of the machine that has the same number, such as the database inside a container of another test, is not the account's. `pkill -u`
	// here once stopped the Postgres of two other packages, when the account had their number.
	t.Cleanup(func() {
		_, _ = run(nil, `systemctl disable --now `+pull.TimerName+`; systemctl stop `+pull.ServiceName+`; rm -f "$1" "$2"; systemctl daemon-reload
loginctl terminate-user ctrlz-pull 2>/dev/null; userdel --force ctrlz-pull; groupdel ctrlz-pull 2>/dev/null; rm -rf "$3" "$4" "$5" "$6" "$7"`,
			service, timer, filepath.Dir(defaults.Repo), backup.DefaultPullHome, filepath.Dir(backup.DefaultGate), install.Tool, dir)
	})
	must(`command -v rrsync && command -v rsync && command -v ssh-keygen`)

	// The server: a stand-in for the one answer of PostgreSQL, the release's own script for the account, and the owner's recipients.
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	stub := "#!/bin/sh\ncase \"$1\" in\n  psql) grep -q system_identifier && echo 7000000000000000001 ;;\n  pull-account) exec sh '" +
		filepath.Join(root, "scripts", "host-backup.sh") + "' pull-account ;;\n  pull-gid) exec sh '" +
		filepath.Join(root, "scripts", "host-backup.sh") + "' pull-gid ;;\n  *) exit 1 ;;\nesac\n"
	id, err := age.GenerateHybridIdentity()
	if err != nil {
		t.Fatal(err)
	}
	recipients := filepath.Join(dir, "recipients.txt")
	for p, body := range map[string]string{filepath.Join(dir, "host-backup.sh"): stub, recipients: id.Recipient().String() + "\n"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// server is a command of the tool on the server, typed in a hardened root shell.
	server := func(args ...string) string {
		t.Helper()
		out, err := run([]string{realDirEnv + "=" + dir}, `umask 077; exec "$@"`, append([]string{self}, args...)...)
		if err != nil {
			t.Fatalf("%q: %v\n%s", args, err, out)
		}
		return out
	}

	_, verifyPub, _ := strings.Cut(server("backup", "init", "--recipients", recipients), "\n")
	verifyFile := filepath.Join(dir, "verify.pub")
	if err := os.WriteFile(verifyFile, []byte(verifyPub), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSpace(must(`getent passwd ctrlz-pull`)), ":"); len(got) != 7 || got[5] != backup.DefaultPullHome || got[6] != "/bin/sh" {
		t.Fatalf("the account: %q", got)
	}
	if pw := strings.TrimSpace(must(`getent shadow ctrlz-pull | cut -d: -f2 | cut -c1`)); pw != "*" && pw != "!" {
		t.Fatal("the account has a usable password")
	}
	// ownNumbers says that the user and the group have numbers from the range of the script, which holds none of a container of the stack.
	ownNumbers := func(when string) {
		t.Helper()
		got := strings.Fields(must(`id -u ctrlz-pull; id -g ctrlz-pull; getent group ctrlz-pull | cut -d: -f3`))
		if len(got) != 3 || got[1] != got[2] {
			t.Fatalf("%s: the numbers of the account and its group: %q", when, got)
		}
		for _, v := range got {
			if n, err := strconv.Atoi(v); err != nil || n < 600 || n > 899 {
				t.Fatalf("%s: the account has the number %q, want one from 600 to 899", when, v)
			}
		}
	}
	ownNumbers("after backup init")

	// archive is one minute run of the timer's work: a segment in a queue that archive.sh already writes to, and, the secrets having
	// changed, a new secrets set, which is what retention keeps with no base backup yet. It returns the segment's object.
	queue, secrets := filepath.Join(dir, "wal"), filepath.Join(dir, "secrets")
	archive := func(timeline, secret string) string {
		t.Helper()
		segment := timeline + "0000000000000001"
		for _, p := range []string{queue, secrets} {
			if err := os.MkdirAll(p, 0o700); err != nil {
				t.Fatal(err)
			}
		}
		for p, body := range map[string]string{filepath.Join(queue, ".on"): "", filepath.Join(queue, segment): strings.Repeat("segment ", 1000),
			filepath.Join(secrets, "a_secret"): secret} {
			if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		server("backup", "run", "wal")
		object := filepath.Join(defaults.Repo, "wal", timeline, segment+".zst.age")
		if _, err := os.Stat(object); err != nil {
			t.Fatalf("the segment was not archived: %v", err)
		}
		return object
	}
	first := archive("00000001", "one")

	// The repository as a version of the tool with no account left it, then allow-pull, as the operator of such a server would run it.
	must(`chown -R root:root "$1" && chmod -R go-rwx "$1"`, filepath.Dir(defaults.Repo))
	// And the account with a number of the stack, as an earlier release could make it (65532 here, which no account of a runner has): allow-pull
	// moves it and gives the repository the group's new number. Nothing has logged in yet, so usermod finds no process of it.
	must(`groupmod --gid 65532 ctrlz-pull && usermod --uid 65532 ctrlz-pull`)
	key, known := filepath.Join(dir, "key"), filepath.Join(dir, "known")
	must(`ssh-keygen -q -t ed25519 -N '' -f "$1"`, key)
	server("backup", "allow-pull", "--from", "127.0.0.1", "--key", key+".pub")
	ownNumbers("after allow-pull on an account with a number of the stack")
	// Written after the account has the repository, under the same umask: a new timeline's directory, its segment and a secrets set.
	// Nothing repairs these before the pull.
	object := archive("00000002", "two")

	must(`ssh-keygen -A && systemctl start ssh`)
	hostKey := strings.Fields(must(`cat /etc/ssh/ssh_host_ed25519_key.pub`))
	if len(hostKey) < 2 {
		t.Fatalf("the host key: %q", hostKey)
	}
	if err := os.WriteFile(known, []byte("127.0.0.1 "+hostKey[0]+" "+hostKey[1]+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// The off-site machine, with the tool's own defaults: the timer, then one run of the service as the timer would start it.
	copyDir := filepath.Join(dir, "copy")
	must(`exec "$@"`, self, "backup", "pull", "--from", "127.0.0.1", "--dir", copyDir, "--verify-key", verifyFile, "--key", key, "--known-hosts", known, "--install")
	if got := strings.TrimSpace(must(`systemctl is-enabled ` + pull.TimerName + ` && systemctl is-active ` + pull.TimerName)); got != "enabled\nactive" {
		t.Fatalf("the timer is %q", got)
	}
	if _, err := run(nil, `systemctl start `+pull.ServiceName); err != nil {
		out, _ := run(nil, `journalctl -u `+pull.ServiceName+` --no-pager -n 60; journalctl -u ssh --no-pager -n 30`)
		t.Fatalf("the pull failed: %v\n%s", err, out)
	}

	// Everything the server holds is in the copy, byte for byte, and the server counts the acknowledgement.
	files, err := catalog.ReadFiles(defaults.Repo)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := catalog.ParseVerifyKeys([]byte(verifyPub))
	if err != nil {
		t.Fatal(err)
	}
	chain, err := catalog.Verify(files, keys, nil)
	if err != nil {
		t.Fatal(err)
	}
	names, err := catalog.ListFiles(defaults.Repo)
	if err != nil {
		t.Fatal(err)
	}
	want, err := filepath.Glob(filepath.Join(defaults.Repo, "secrets", "*"))
	if err != nil || len(want) != 2 {
		t.Fatalf("the secrets sets: %q, %v", want, err)
	}
	for _, n := range names {
		want = append(want, filepath.Join(defaults.Repo, filepath.Base(n)))
	}
	for _, p := range want {
		rel, err := filepath.Rel(defaults.Repo, p)
		if err != nil {
			t.Fatal(err)
		}
		at, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(copyDir, rel))
		if err != nil || !bytes.Equal(got, at) {
			t.Errorf("the copy of %s differs: %v", rel, err)
		}
	}
	last, _, ok := chain.Last()
	acked, okAck := backup.ReadAck(defaults.PullAck, chain)
	if !ok || !okAck || acked.N != last.N {
		t.Fatalf("the acknowledgement: %v %d, the last line %d", okAck, acked.N, last.N)
	}

	// What the key and the account may not do.
	client := `ssh -i "$1" -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile="$2" -o StrictHostKeyChecking=yes ctrlz-pull@127.0.0.1 "$3"`
	marker := filepath.Join(dir, "reached-a-shell")
	if _, err := run(nil, client, key, known, "touch "+marker); err == nil {
		t.Error("the key ran a command of its own")
	}
	if _, err := os.Lstat(marker); err == nil {
		t.Fatal("the key reached a shell")
	}
	if _, err := run(nil, `rsync -e "ssh -i $1 -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile=$2 -o StrictHostKeyChecking=yes" "$3" ctrlz-pull@127.0.0.1:./planted`,
		key, known, recipients); err == nil {
		t.Error("the key wrote to the server")
	}
	if _, err := os.Lstat(filepath.Join(defaults.Repo, "planted")); err == nil {
		t.Fatal("a file of the off-site machine is in the repository")
	}
	for what, script := range map[string]string{
		"moved .ssh aside":         "mv " + backup.DefaultPullHome + "/.ssh " + backup.DefaultPullHome + "/moved",
		"wrote its own key":        "echo x >> " + backup.DefaultPullHome + "/.ssh/authorized_keys",
		"replaced the gate":        "echo x >> " + backup.DefaultGate,
		"wrote in the repository":  "touch " + defaults.Repo + "/planted",
		"removed a catalog object": "rm -f " + object,
	} {
		if _, err := run(nil, `runuser -u ctrlz-pull -- /bin/sh -c "$1"`, script); err == nil {
			t.Errorf("the account %s", what)
		}
	}
	// The same account reads what it may, segments of both runs included: the checks above are not ones that fail for everything.
	must(`runuser -u ctrlz-pull -- /bin/sh -c "$1"`, "cat "+first+" "+object+" >/dev/null")

	// The operator cuts the account off; a restore then finds a repository that is root's alone. It gives it to the group again, which
	// it finds on the real host, and leaves the account cut off (BACKUPFIX-S4-1).
	must(`usermod --shell /usr/sbin/nologin ctrlz-pull && chown -R root:root "$1" && chmod -R go-rwx "$1"`, filepath.Dir(defaults.Repo))
	var said bytes.Buffer
	releaseScript := BackupDeps{Script: filepath.Join(root, "scripts", "host-backup.sh")}
	shareRestoredRepo(context.Background(), Env{Stderr: &said, Backup: releaseScript}, defaults.Repo)
	if said.Len() != 0 {
		t.Fatalf("the restore could not share the repository: %s", said.String())
	}
	if got := strings.Split(strings.TrimSpace(must(`getent passwd ctrlz-pull`)), ":"); len(got) != 7 || got[6] != "/usr/sbin/nologin" {
		t.Errorf("a restore changed the disabled account: %q", got)
	}
	if got := strings.TrimSpace(must(`stat -c '%U:%G %a' "$1"`, object)); got != "root:ctrlz-pull 640" {
		t.Errorf("the object after the restore: %q", got)
	}

	// An account that was made by hand before this release (S1-2): it owns its .ssh, which holds a second key file, and it sits in another
	// group; its state directory was turned into a link at a directory of root. The verb sets all of it right.
	of := filepath.Join(dir, "root-only")
	must(`install -d -o root -g root -m 0700 "$1" && usermod --groups users ctrlz-pull
home=/var/lib/ctrlz-pull
chown -R ctrlz-pull:ctrlz-pull "$home/.ssh" && printf 'ssh-ed25519 planted\n' > "$home/.ssh/authorized_keys2"
printf 'ssh-ed25519 planted\n' >> "$home/.ssh/authorized_keys"
rm -rf "$home/state" && ln -s "$1" "$home/state"`, of)
	must(`sh "$1" pull-account >/dev/null`, filepath.Join(root, "scripts", "host-backup.sh"))
	for p, stat := range map[string]string{backup.DefaultPullHome + "/.ssh": "root:root 755 directory", backup.DefaultPullHome + "/state": "ctrlz-pull:ctrlz-pull 755 directory",
		of: "root:root 700 directory"} {
		if got := strings.TrimSpace(must(`stat -c '%U:%G %a %F' "$1"`, p)); got != stat {
			t.Errorf("%s is %q, want %q", p, got, stat)
		}
	}
	for _, p := range []string{"/.ssh/authorized_keys2", "/.ssh/authorized_keys"} {
		if _, err := os.Lstat(backup.DefaultPullHome + p); err == nil {
			t.Errorf("%s, which the account could write, stayed", p)
		}
	}
	if got := strings.TrimSpace(must(`id -nG ctrlz-pull`)); got != "ctrlz-pull" {
		t.Errorf("the account's groups: %q", got)
	}
}

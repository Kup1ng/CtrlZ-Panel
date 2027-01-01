package hostops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
)

// DoctorCheck is one row of `ctrlz doctor` (p6-ops 9.4). Detail names the path or the rule, never a value of a secret.
type DoctorCheck struct {
	Name   string
	OK     bool
	Detail string
}

// DoctorEnv is what doctor reads, replaced in tests.
type DoctorEnv struct {
	Paths   InstallPaths
	Run     Runner
	Compose Composer
	Now     func() time.Time
	// Owner gives a file's owner; the kernel's (ownerOf, Linux) by default. A test is not root and gives owners by path.
	Owner func(path string, fi os.FileInfo) (uid, gid int, ok bool)
	// FreeGiB reads the free space of a path; freeDiskGiB by default.
	FreeGiB func(path string) (int64, error)
}

// MinDoctorFreeGiB is the free space under /srv/ctrlz below which doctor fails the row: a restore, an upgrade and a Postgres write-ahead
// log all need room, and a full disk stops the stack in ways that are hard to read.
const MinDoctorFreeGiB = 10

// maxWalk bounds the walk of the release's configuration files, so a directory a service filled cannot make doctor run for long.
const maxWalk = 20000

// keptOldKey is the name a key rotation gives the key it replaced: the owner deletes it by hand once the following root is installed.
var keptOldKey = regexp.MustCompile(`^(policy_key|catalog_key)\.[0-9a-f]{1,64}\.old$`)

// Doctor checks every row of the table of 9.4, the free space, the loaded firewall and the health, and reports kek_root while it is on
// this host. It changes nothing and takes no lock.
func Doctor(ctx context.Context, env DoctorEnv) []DoctorCheck {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Owner == nil {
		env.Owner = func(_ string, fi os.FileInfo) (int, int, bool) { return ownerOf(fi) }
	}
	if env.FreeGiB == nil {
		env.FreeGiB = freeDiskGiB
	}
	d := &doctor{env: env}
	d.mounts()
	d.space()
	d.firewall(ctx)
	d.health(ctx)
	d.kek()
	d.adminOTP()
	d.adopt()
	d.upgrade(ctx)
	return d.out
}

// upgrade is the row of a run of `ctrlz upgrade` or `rollback` that is open: with its unit at work it is on its way, and without one it
// waits for a person.
func (d *doctor) upgrade(ctx context.Context) {
	dir := d.env.Paths.HostTool.OpsDir
	if dir == "" {
		return
	}
	const row = "upgrade run"
	st, err := UpgradeStateStore{Dir: dir}.Read()
	switch {
	case err != nil:
		d.add(row, false, "%v: run `ctrlz upgrade --status`", err)
		return
	case st == nil || st.Ended:
		return
	}
	if u, uerr := ReadUpgradeUnit(ctx, d.env.Run); uerr == nil && u.Working() {
		d.add(row, true, "a %s of release %s to %s is going on in its unit", st.Kind, st.From, st.To)
		return
	}
	d.add(row, false, "a %s of release %s to %s is open and nothing works on it: run `ctrlz upgrade --status`", st.Kind, st.From, st.To)
}

// adopt is the row of the panel conversion, on a host that has a record of one (p7-panel-convert 10). The old side of an adopted
// panel holds a second copy of every tenant's data, so one that stays past its end is a finding.
func (d *doctor) adopt() {
	dir := d.env.Paths.HostTool.OpsDir
	if dir == "" {
		return
	}
	f := AdoptStore{Dir: dir}.Load()
	if !f.Exists {
		return
	}
	const row = "panel conversion"
	st := f.State
	switch {
	case f.Problem != nil:
		d.add(row, false, "%s: %v; run `ctrlz adopt status`", f.Path, f.Problem)
	case !f.Finished:
		d.add(row, false, "a conversion is open: run `ctrlz adopt status`")
	case st.Result != hostlock.AdoptAdopted:
		d.add(row, true, "the conversion went back to the old panel")
	case st.RemovedAt != "":
		d.add(row, true, "adopted, and the old panel's files are removed")
	default:
		if after, err := time.Parse(time.RFC3339, st.RemoveAfter); err == nil && d.env.Now().Before(after.Add(adoptCleanupGrace)) {
			d.add(row, true, "adopted; the old panel's files are kept until %s", st.RemoveAfter)
			return
		}
		d.add(row, false, "the old panel's files were to go after %s: run `ctrlz adopt cleanup`", st.RemoveAfter)
	}
}

type doctor struct {
	env DoctorEnv
	out []DoctorCheck
}

func (d *doctor) add(name string, ok bool, format string, a ...any) {
	d.out = append(d.out, DoctorCheck{Name: name, OK: ok, Detail: printable(fmt.Sprintf(format, a...))})
}

// printable makes a detail safe for root's terminal. A detail names paths below directories a service writes (the NTS directory the
// hub fills, the inbox) and the names the stack reports, and a file name can hold an escape sequence that moves the cursor and
// rewrites the rows above it, so a failed row could look like an OK one (O10-r1-9 of round 2). Every byte outside printable ASCII
// is written as \xNN. It is applied in one place for every row, so a row added later is covered too.
func printable(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 || c > 0x7e {
			fmt.Fprintf(&b, "\\x%02x", c)
		} else {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// owned judges one path against an owner and a mode, with the owner reader of this run (ownedAs).
func (d *doctor) owned(path string, wantUID, wantGID int, anyGID bool, wantMode os.FileMode, dir bool) (string, bool) {
	return ownedAs(os.Lstat, d.env.Owner, path, wantUID, wantGID, anyGID, wantMode, dir)
}

// ownedAs judges one path against an owner and a mode. A link is never followed: a path that is one is a finding. It is a function of its
// own because `bundle import` holds the inbox to the very rule doctor's row does (bundleimport.go), and two copies of a rule drift.
func ownedAs(lstat func(string) (os.FileInfo, error), owner func(string, os.FileInfo) (int, int, bool),
	path string, wantUID, wantGID int, anyGID bool, wantMode os.FileMode, dir bool) (string, bool) {
	fi, err := lstat(path)
	if err != nil {
		return path + ": not found", false
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return path + ": is a link", false
	}
	if dir != fi.IsDir() {
		return path + ": is not the kind of file expected", false
	}
	uid, gid, ok := owner(path, fi)
	if !ok {
		return path + ": the owner cannot be read here", false
	}
	if uid != wantUID || (!anyGID && gid != wantGID) {
		return fmt.Sprintf("%s: owner %d:%d, want %d", path, uid, gid, wantUID), false
	}
	got := fi.Mode() & (os.ModePerm | os.ModeSetgid)
	if got != wantMode {
		return fmt.Sprintf("%s: mode %04o, want %04o", path, uint32(got), uint32(wantMode)), false
	}
	return "", true
}

// configFile says a file of the release is one the table's first row names: read by a service that runs as another user.
func configFile(name string) bool {
	switch name {
	case "Caddyfile":
		return true
	}
	for _, ext := range []string{".conf", ".sh", ".lua", ".xml", ".sql"} {
		if strings.HasSuffix(name, ext) {
			return true
		}
	}
	return false
}

func (d *doctor) mounts() {
	p := d.env.Paths
	// Row 1: the configuration files of the release, root, files 0644 and directories 0755.
	bad, n := []string{}, 0
	root := filepath.Join(p.Opt, "current", "deploy")
	if _, err := os.Stat(root); err != nil {
		d.add("config files", false, "%s: not found", root)
	} else {
		// scripts/ and host/ too: root runs or installs every file there, not only those with the names a container reads.
		for _, tree := range []string{"deploy", "scripts", "host"} {
			_ = filepath.WalkDir(filepath.Join(p.Opt, "current", tree), func(path string, e fs.DirEntry, err error) error {
				if err != nil || n > maxWalk {
					return nil
				}
				n++
				if e.IsDir() {
					if msg, ok := d.owned(path, 0, 0, true, 0o755, true); !ok {
						bad = append(bad, msg)
					}
					return nil
				}
				if tree != "deploy" || configFile(e.Name()) {
					if msg, ok := d.owned(path, 0, 0, true, 0o644, false); !ok {
						bad = append(bad, msg)
					}
				}
				return nil
			})
		}
		// `install` and `upgrade` refuse one of these two as a link of another user: said here, before they do.
		for _, dir := range []string{p.Opt, filepath.Join(p.Opt, "releases")} {
			if li, err := os.Lstat(dir); err == nil && li.Mode()&fs.ModeSymlink != 0 {
				if uid, _, ok := d.env.Owner(dir, li); ok && uid != 0 {
					bad = append(bad, fmt.Sprintf("%s: a link of uid %d, want root: run `chown -h root:root %s`, do not remove it", dir, uid, dir))
				}
			}
		}
		// The directories above them: whoever can write one can swap the release that root runs. A link is followed, since `current` is one.
		for _, dir := range []string{filepath.Dir(p.Opt), p.Opt, filepath.Join(p.Opt, "releases"), filepath.Join(p.Opt, "current")} {
			fi, err := os.Stat(dir)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				bad = append(bad, dir+": cannot be read")
				continue
			}
			if uid, _, ok := d.env.Owner(dir, fi); !ok || uid != 0 || fi.Mode().Perm()&0o022 != 0 {
				bad = append(bad, fmt.Sprintf("%s: owner %d, mode %04o, want root with no write for group or others", dir, uid, uint32(fi.Mode().Perm())))
			}
		}
		d.add("config files", len(bad) == 0 && n <= maxWalk, "%s", firstFew(bad, n > maxWalk, "root, files 0644, directories 0755"))
	}
	// Row 2: the secrets, root 0444 in a 0700 directory.
	var sbad []string
	if msg, ok := d.owned(p.Secrets, 0, 0, true, 0o700, true); !ok {
		sbad = append(sbad, msg)
	} else if ents, err := os.ReadDir(p.Secrets); err == nil {
		for _, e := range ents {
			if e.IsDir() {
				continue
			}
			if msg, ok := d.owned(filepath.Join(p.Secrets, e.Name()), 0, 0, true, 0o444, false); !ok {
				// kek_root is the one secret the host keeps for its owner, root 0400 (AUTH 8.3), and is read by no container. An old
				// key a rotation kept aside (policy_key.<id>.old, catalog_key.<id>.old) is 0400 too, for as long as the operator waits
				// for the following root to be installed (P7 10.6, p6-ops 4.2): a fresh rotation must not turn this row red.
				if e.Name() == "kek_root" || keptOldKey.MatchString(e.Name()) {
					if msg2, ok2 := d.owned(filepath.Join(p.Secrets, e.Name()), 0, 0, true, 0o400, false); ok2 {
						continue
					} else {
						msg = msg2
					}
				}
				sbad = append(sbad, msg)
			}
		}
	}
	d.add("secrets", len(sbad) == 0, "%s", firstFew(sbad, false, "root, files 0444, directory 0700"))
	// Row 3: the directories the services write, owned by 65532 as 3.3 says.
	var wbad []string
	for _, s := range dirSpecs(p) {
		if s.uid != serviceUID {
			continue
		}
		if msg, ok := d.owned(s.path, s.uid, s.uid, true, s.mode, true); !ok {
			wbad = append(wbad, msg)
		}
	}
	d.add("service directories", len(wbad) == 0, "%s", firstFew(wbad, false, "bundles, catalog, geoip, inbox and hostfw owned by 65532"))
	// Row 4: trust, root 0755 with files 0644.
	var tbad []string
	if msg, ok := d.owned(p.Trust, 0, 0, true, 0o755, true); !ok {
		tbad = append(tbad, msg)
	}
	_ = filepath.WalkDir(p.Trust, func(path string, e fs.DirEntry, err error) error {
		if err != nil || path == p.Trust {
			return nil
		}
		want, dir := os.FileMode(0o644), false
		if e.IsDir() {
			want, dir = 0o755, true
		}
		if msg, ok := d.owned(path, 0, 0, true, want, dir); !ok {
			tbad = append(tbad, msg)
		}
		return nil
	})
	d.add("trust", len(tbad) == 0, "%s", firstFew(tbad, false, "root, files 0644, directories 0755"))
	// Row 5: the NTS directory of chrony, 65532 with group _chrony, 2750 and files 0640.
	nts := filepath.Join(p.Chrony, "ctrlz-nts")
	var nbad []string
	if gid, err := groupID(p.EtcGroup, "_chrony"); err != nil {
		nbad = append(nbad, "the group _chrony does not exist")
	} else {
		if msg, ok := d.owned(nts, serviceUID, gid, false, os.ModeSetgid|0o750, true); !ok {
			nbad = append(nbad, msg)
		}
		if ents, err := os.ReadDir(nts); err == nil {
			for _, e := range ents {
				if msg, ok := d.owned(filepath.Join(nts, e.Name()), serviceUID, gid, false, 0o640, false); !ok {
					nbad = append(nbad, msg)
				}
			}
		}
	}
	d.add("chrony nts directory", len(nbad) == 0, "%s", firstFew(nbad, false, "65532, group _chrony, 2750, files 0640"))
}

// firstFew keeps a failure line short: the first three findings and a count.
func firstFew(bad []string, truncated bool, ok string) string {
	if truncated {
		return "more than 20000 entries: not walked to the end"
	}
	if len(bad) == 0 {
		return ok
	}
	if len(bad) > 3 {
		return strings.Join(bad[:3], "; ") + fmt.Sprintf("; and %d more", len(bad)-3)
	}
	return strings.Join(bad, "; ")
}

func (d *doctor) space() {
	free, err := d.env.FreeGiB(d.env.Paths.Srv)
	switch {
	case err != nil:
		d.add("free space", false, "%s: not readable", d.env.Paths.Srv)
	case free < MinDoctorFreeGiB:
		d.add("free space", false, "%d GiB free under %s, at least %d wanted", free, d.env.Paths.Srv, MinDoctorFreeGiB)
	default:
		d.add("free space", true, "%d GiB free under %s", free, d.env.Paths.Srv)
	}
}

// firewall reads the loaded table (the table is the fact; firewall.json says what the timer saw) and the state the timer keeps.
func (d *doctor) firewall(ctx context.Context) {
	out, err := d.env.Run.Run(ctx, "nft", "list", "table", "inet", "ctrlz_panel")
	switch {
	case err != nil:
		d.add("firewall table", false, "inet ctrlz_panel is not loaded")
	case strings.Count(string(out), "policy drop") < 2:
		d.add("firewall table", false, "inet ctrlz_panel is loaded without policy drop on both chains")
	default:
		d.add("firewall table", true, "inet ctrlz_panel is loaded with policy drop")
	}
	// The two units that start every run after the boot's. One that is enabled and not active (systemd drops a unit to break an ordering
	// cycle) shows nowhere else: the loaded table is good, and firewall.json is only late five minutes later, and never while the other
	// one still runs.
	var down []string
	for _, u := range firewallStarters() {
		if _, err := d.env.Run.Run(ctx, "systemctl", "is-active", "--quiet", u); err != nil {
			down = append(down, u+" is not active")
		}
	}
	d.add("firewall units", len(down) == 0, "%s", firstFew(down, false, strings.Join(firewallStarters(), " and ")+" are active"))
	b, err := os.ReadFile(d.env.Paths.Firewall.StateDir + "/firewall.json")
	if err != nil {
		d.add("firewall state", false, "firewall.json is missing: the timer has not run")
		return
	}
	var st hostfw.State
	if json.Unmarshal(b, &st) != nil {
		d.add("firewall state", false, "firewall.json does not parse")
		return
	}
	_, release := os.Lstat(filepath.Join(d.env.Paths.Opt, "current"))
	if st.Standing(d.env.Now(), release == nil) {
		d.add("firewall state", false, "host_firewall stands: %s", failureLine(st))
		return
	}
	d.add("firewall state", true, "no failure in the last 24 hours")
}

func failureLine(st hostfw.State) string {
	if len(st.Failures) > 0 {
		return strings.Join(st.Failures, "; ")
	}
	return "a failure or a changed table within 24 hours, or the timer is late"
}

// oneShot says a service runs once and ends with exit 0.
func oneShot(name string) bool {
	switch name {
	case "caddy-init", "migrate", "rekey", "domain-apply", "migrate-analytics":
		return true
	}
	return false
}

func (d *doctor) health(ctx context.Context) {
	if d.env.Compose == nil {
		d.add("services", false, "the compose script is not available")
		return
	}
	out, err := d.env.Compose.Do(ctx, "health")
	if err != nil {
		d.add("services", false, "the stack's state was not read")
		return
	}
	var bad []string
	n := 0
	for _, l := range strings.Split(strings.TrimSpace(string(out)), "\n") {
		f := strings.Fields(l)
		if len(f) < 2 {
			continue
		}
		n++
		name, state := f[0], f[1]
		health, exit := "", "0"
		if len(f) == 4 {
			health, exit = f[2], f[3]
		} else if len(f) == 3 {
			exit = f[2]
		}
		switch {
		case state == "running" && (health == "" || health == "healthy"):
		case state == "exited" && oneShot(name) && exit == "0":
		default:
			bad = append(bad, fmt.Sprintf("%s is %s %s", name, state, health))
		}
	}
	switch {
	case n == 0:
		d.add("services", false, "no service is listed: the stack is not up")
	case len(bad) > 0:
		d.add("services", false, "%s", firstFew(bad, false, ""))
	default:
		d.add("services", true, "%d services running or finished", n)
	}
}

// adminOTP is the row of one-time password files (p7-admin-ops 10.10.2). It is always OK, like the kek_root row: a FAIL row would make
// doctor exit 1 for good on a host where the operator keeps /etc/ctrlz/bootstrap-password, and these files are root-only and expire.
// The detail gives counts and ages, never a file name that a run made. Nothing is removed here.
func (d *doctor) adminOTP() {
	d.add("admin-otp", true, "%s", AdminOTPOf(d.env.Paths, d.env.Compose, d.env.Now).Detail())
}

// kek reports kek_root while it is on this host: AUTH 8.3 wants it on offline media and gone from here. It is a warning of the
// install, not a failure of the host, so the row is always OK and its detail says which.
func (d *doctor) kek() {
	if _, err := os.Lstat(filepath.Join(d.env.Paths.Secrets, "kek_root")); err == nil {
		d.add("kek_root", true, "kek_root is on this host: copy it to offline media and delete it from here (AUTH 8.3)")
		return
	}
	d.add("kek_root", true, "kek_root is not on this host")
}

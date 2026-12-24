package lint_test

import (
	"encoding/xml"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The static half of what p7-admin-ops 9.2 and 13.2 X6 say about the Compose side of the backup (package B0). What a test of a running
// server proves is in internal/store/catalogtest (backup_wiring_test.go) and in clickhouse_backup_container_test.go; this file reads text
// and needs no Docker:
//
//  1. Reach. The queue of WAL segments (volume walarchive) and the target of pg_basebackup (backup_staging) are mounted by postgres and
//     by nothing else, the ClickHouse disk (backups) by clickhouse and nothing else, and no service binds the repository of the host, the
//     state directory of the host tool, the directory of its keys or a Docker volume directory. A service that parses hostile data must
//     not be able to read a backup, plain or not, so the rule is about who mounts, not about how a mount is written.
//  2. No identity. The host tool never holds an age identity (9.3), so no file name or key text of one appears in Compose, in the scripts
//     or in the hooks.
//  3. Postgres. archive_command, archive_mode, archive_timeout, wal_keep_size and wal_level are in postgresql.conf and not on the command
//     line (a -c flag would also hide an ALTER SYSTEM that the host alerts on), the command names archive.sh as mounted, and pg_hba.conf
//     opens one replication line: local, postgres, peer.
//  4. ClickHouse. ctrlz_backup may BACKUP the tables of the migrations except dns_raw, and ctrlz_meta, and holds no other right; it logs in
//     from the loopback only; no other user holds BACKUP; the disk and backups.allowed_disk are the ones the Compose volume feeds, with no
//     allowed_path, so a backup can be written nowhere else.

// backupVolumeOwner is the one service that mounts each backup volume, and where.
var backupVolumeOwner = map[string]struct{ service, target string }{
	"walarchive":     {"postgres", "/walarchive"},
	"backup_staging": {"postgres", "/backup-staging"},
	"backups":        {"clickhouse", "/backups"},
}

// backupForbiddenSources are the host paths that only the host tool, a root process outside Compose, may read.
var backupForbiddenSources = []string{"/var/backups", "/etc/ctrlz/backup", "ctrlz-ops", "/var/lib/docker", "docker.sock", "ctrlz-walfeed"}

// backupComposeProblems judges the text of a Compose file for the reach of the backup volumes and its secret.
func backupComposeProblems(text string) []string {
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(text), &doc); err != nil {
		return []string{"docker-compose.yml: " + err.Error()}
	}
	var out []string
	services := composeMap(doc["services"])
	declared := composeMap(doc["volumes"])
	mounts := map[string][]string{} // volume -> "service target mode"
	names := make([]string, 0, len(services))
	for n := range services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, name := range names {
		s := composeMap(services[name])
		vols, _ := composeStrings(s["volumes"])
		for _, v := range vols {
			parts := strings.Split(v, ":")
			src := parts[0]
			for _, bad := range backupForbiddenSources {
				if strings.Contains(src, bad) {
					out = append(out, name+" mounts "+v+": the host tool alone reads "+bad+" (p7-admin-ops 13.2 X6)")
				}
			}
			if _, isBackup := backupVolumeOwner[src]; isBackup {
				mode := ""
				if len(parts) == 3 {
					mode = parts[2]
				}
				mounts[src] = append(mounts[src], name+" "+parts[1]+" "+mode)
			}
		}
		secrets, _ := composeStrings(s["secrets"])
		for _, sec := range secrets {
			if sec == "clickhouse_backup_password" && name != "clickhouse" {
				out = append(out, name+" holds clickhouse_backup_password: the host tool reaches that user through the clickhouse container, and no service has its password")
			}
		}
	}
	for vol, want := range backupVolumeOwner {
		if _, ok := declared[vol]; !ok {
			out = append(out, "the volume "+vol+" is not declared")
		}
		got := mounts[vol]
		switch {
		case len(got) == 0:
			out = append(out, want.service+" does not mount the volume "+vol)
		case len(got) > 1:
			out = append(out, "the volume "+vol+" is mounted more than once, by: "+strings.Join(got, "; ")+"; only "+want.service+" may mount it")
		case got[0] != want.service+" "+want.target+" ":
			out = append(out, "the volume "+vol+" is mounted as \""+got[0]+"\", want the service "+want.service+" at "+want.target+" and writable")
		}
	}
	// The secret itself: held, and declared.
	if sec, _ := composeStrings(composeMap(services["clickhouse"])["secrets"]); !contains(sec, "clickhouse_backup_password") {
		out = append(out, "clickhouse does not hold clickhouse_backup_password")
	}
	sort.Strings(out)
	return out
}

// backupPostgresProblems judges postgresql.conf, pg_hba.conf and the Compose command of the postgres service.
func backupPostgresProblems(composeText, conf, hba string) []string {
	var out []string
	for key, want := range map[string]string{
		"archive_mode":    "on",
		"archive_command": "sh /ctrlz-postgres/archive.sh %p %f",
		"archive_timeout": "60",
		"wal_keep_size":   "1GB",
		"wal_level":       "replica",
	} {
		if got, found := confValue(conf, key); !found || got != want {
			out = append(out, "postgresql.conf: "+key+" = \""+got+"\" (set "+boolWord(found)+"), want \""+want+"\" (p7-admin-ops 9.2)")
		}
	}
	var doc struct {
		Services map[string]struct {
			Command []string `yaml:"command"`
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(composeText), &doc); err != nil {
		return append(out, "docker-compose.yml: "+err.Error())
	}
	pg := doc.Services["postgres"]
	for _, arg := range pg.Command {
		if strings.HasPrefix(arg, "archive_") || strings.HasPrefix(arg, "wal_keep_size") || strings.HasPrefix(arg, "wal_level") {
			out = append(out, "the postgres command line sets "+arg+": a -c flag overrides the file and an ALTER SYSTEM, which the host tool must see")
		}
	}
	if !contains(pg.Volumes, "./postgres/archive.sh:/ctrlz-postgres/archive.sh:ro") {
		out = append(out, "postgres does not mount archive.sh read-only at /ctrlz-postgres/archive.sh, where archive_command runs it")
	}
	// pg_hba.conf: the one replication line.
	var repl []string
	for _, ln := range strings.Split(hba, "\n") {
		if i := strings.Index(ln, "#"); i >= 0 {
			ln = ln[:i]
		}
		f := strings.Fields(ln)
		if len(f) < 4 {
			continue
		}
		for _, db := range strings.Split(f[1], ",") {
			if db == "replication" {
				repl = append(repl, strings.Join(f, " "))
			}
		}
	}
	if len(repl) != 1 || repl[0] != "local replication postgres peer" {
		out = append(out, "pg_hba.conf has the replication lines "+strings.Join(repl, " | ")+"; want exactly \"local replication postgres peer\" (p7-admin-ops 9.2)")
	}
	sort.Strings(out)
	return out
}

// diskGrant reads "GRANT <privileges> ON DISK" into its upper-cased privilege list; ok is false for a grant on anything else.
func diskGrant(q string) (privs []string, ok bool) {
	q = strings.ToUpper(strings.Join(strings.Fields(q), " "))
	rest, found := strings.CutPrefix(q, "GRANT ")
	if !found {
		return nil, false
	}
	list, target, found := strings.Cut(rest, " ON ")
	if !found || strings.TrimSpace(target) != "DISK" {
		return nil, false
	}
	for _, p := range strings.Split(list, ",") {
		privs = append(privs, strings.TrimSpace(p))
	}
	return privs, true
}

func boolWord(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// backupClickHouseProblems judges users.xml and ctrlz.xml against the tables the migrations make and the Compose file.
func backupClickHouseProblems(composeText, usersXML, serverXML string, tables []string) []string {
	var out []string
	var users, server xnode
	if err := xml.Unmarshal([]byte(usersXML), &users); err != nil {
		return []string{"users.xml: " + err.Error()}
	}
	if err := xml.Unmarshal([]byte(serverXML), &server); err != nil {
		return []string{"ctrlz.xml: " + err.Error()}
	}
	us, _ := users.child("users")
	var got []string
	seen := false
	migratorReads := false
	for _, u := range us.Nodes {
		name := u.XMLName.Local
		var grants []string
		if g, ok := u.child("grants"); ok {
			for _, q := range g.Nodes {
				grants = append(grants, q.text())
			}
		}
		// Every grant on a disk is read as its privilege list and its target, so a combined grant ("GRANT READ, WRITE ON DISK") or the
		// wider SOURCES cannot hide from a substring match (P7B0-r3-3). ctrlz_backup may hold exactly WRITE and ctrlz_migrator exactly READ
		// (the restore of p7-admin-ops 9.6 item 9); WRITE on the migrator would let it copy dns_raw, which open question 4 keeps out of the
		// backups, onto the disk.
		for _, q := range grants {
			privs, onDisk := diskGrant(q)
			if !onDisk {
				continue
			}
			switch name {
			case "ctrlz_backup":
				if strings.Join(privs, ",") != "WRITE" {
					out = append(out, "ctrlz_backup holds "+q+": it writes backups and never reads one back; WRITE is the one disk right it holds")
				}
			case "ctrlz_migrator":
				if strings.Join(privs, ",") == "READ" {
					migratorReads = true
				} else {
					out = append(out, "ctrlz_migrator holds "+q+": READ ON DISK is the one disk right it holds; it restores and never writes a backup")
				}
			default:
				out = append(out, name+" holds "+q+": only ctrlz_migrator may restore from a disk, and only ctrlz_backup may write to one")
			}
		}
		if name == "ctrlz_migrator" {
			out = append(out, migratorNetworkProblems(composeText, u)...)
		}
		if name != "ctrlz_backup" {
			for _, q := range grants {
				if strings.Contains(q, "BACKUP") || strings.Contains(q, "ALL") && name != "ctrlz_migrator" {
					out = append(out, name+" holds "+q+": only ctrlz_backup may back up")
				}
			}
			continue
		}
		seen = true
		got = grants
		net, ok := u.child("networks")
		var ips []string
		if ok {
			for _, ip := range net.Nodes {
				ips = append(ips, ip.text())
			}
		}
		sort.Strings(ips)
		if strings.Join(ips, ",") != "127.0.0.1,::1" {
			out = append(out, "ctrlz_backup logs in from "+strings.Join(ips, ",")+"; want the loopback only (127.0.0.1 and ::1), since the host tool runs clickhouse-client inside the container")
		}
		if p, _ := u.child("profile"); p.text() != "ctrlz_backup" {
			out = append(out, "ctrlz_backup runs under the profile "+p.text())
		}
	}
	if !seen {
		return append(out, "users.xml has no ctrlz_backup")
	}
	if !migratorReads {
		out = append(out, "ctrlz_migrator lacks GRANT READ ON DISK: no user could run the RESTORE of 'ctrlz restore full --clickhouse', and the restore package may not edit users.xml (p7-admin-ops 14)")
	}
	var want []string
	for _, tb := range tables {
		if tb != "dns_raw" {
			want = append(want, "GRANT BACKUP ON ctrlz."+tb)
		}
	}
	want = append(want, "GRANT BACKUP ON ctrlz_meta.*")
	// The source grant the pinned 26.8 asks for (first GitHub run of B0). It is global; allowed_disk below is what keeps it to one disk.
	want = append(want, "GRANT WRITE ON DISK")
	sort.Strings(want)
	sort.Strings(got)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		out = append(out, "ctrlz_backup holds\n  "+strings.Join(got, "\n  ")+"\nwant (every table of the migrations but dns_raw, which open question 4 leaves out, and ctrlz_meta, and no SELECT, so no row)\n  "+strings.Join(want, "\n  "))
	}

	// The disk of ctrlz.xml, and the volume that feeds it.
	diskPath := ""
	if sc, ok := server.child("storage_configuration"); ok {
		if ds, ok := sc.child("disks"); ok {
			for _, d := range ds.Nodes {
				if d.XMLName.Local != "backups" {
					out = append(out, "ctrlz.xml defines the disk "+d.XMLName.Local+": the backups disk is the only one this file adds")
					continue
				}
				if ty, _ := d.child("type"); ty.text() != "local" {
					out = append(out, "the disk backups is of type "+ty.text()+", want local")
				}
				p, _ := d.child("path")
				diskPath = p.text()
			}
		}
	}
	if diskPath != "/backups/" {
		out = append(out, "the disk backups has the path \""+diskPath+"\", want /backups/ (the volume backups is mounted there)")
	}
	// A BACKUP copies files on the server pool, which max_threads of a profile does not bound (finding P7B0-r1-1).
	if bt, has := server.child("backup_threads"); !has || bt.text() != "2" {
		out = append(out, "ctrlz.xml does not set backup_threads to 2: a BACKUP would copy on the default pool of 16 threads")
	}
	b, ok := server.child("backups")
	if !ok {
		out = append(out, "ctrlz.xml has no <backups> section: a BACKUP could then go to no disk, or to any the user names")
	} else {
		if d, _ := b.child("allowed_disk"); d.text() != "backups" {
			out = append(out, "backups.allowed_disk is \""+d.text()+"\", want backups")
		}
		if _, has := b.child("allowed_path"); has {
			out = append(out, "backups.allowed_path is set: a BACKUP TO File(...) could then write the path outside the disk")
		}
	}
	var doc struct {
		Services map[string]struct {
			Volumes []string `yaml:"volumes"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(composeText), &doc); err != nil {
		return append(out, "docker-compose.yml: "+err.Error())
	}
	if !contains(doc.Services["clickhouse"].Volumes, "./clickhouse/client.sh:/ctrlz-clickhouse/client.sh:ro") {
		out = append(out, "clickhouse does not mount client.sh read-only at /ctrlz-clickhouse/client.sh, where the host tool runs its client without a password on a command line")
	}
	if !contains(doc.Services["clickhouse"].Volumes, "backups:"+strings.TrimSuffix(diskPath, "/")) {
		out = append(out, "clickhouse does not mount the volume backups at the path of the disk ("+diskPath+")")
	}
	sort.Strings(out)
	return out
}

// migratorNetworkProblems holds the networks of ctrlz_migrator to the fixed address of migrate-analytics and the loopback of the clickhouse
// container (D138 P7B0-r3-4): the user owns every table and holds READ ON DISK, so no other container may log in with its password, and
// the host tool restores through "docker compose exec", which comes from the loopback. The address is read from the Compose file, so the
// two cannot drift apart.
func migratorNetworkProblems(composeText string, u xnode) []string {
	var doc struct {
		Services map[string]struct {
			Networks yaml.Node `yaml:"networks"`
		} `yaml:"services"`
	}
	if err := yaml.Unmarshal([]byte(composeText), &doc); err != nil {
		return []string{"docker-compose.yml: " + err.Error()}
	}
	addr := ""
	if n := doc.Services["migrate-analytics"].Networks; n.Kind == yaml.MappingNode {
		var m map[string]struct {
			IPv4 string `yaml:"ipv4_address"`
		}
		if err := n.Decode(&m); err == nil {
			addr = m["backend"].IPv4
		}
	}
	if addr == "" {
		return []string{"migrate-analytics has no fixed address on backend, so ctrlz_migrator cannot be held to it"}
	}
	var ips []string
	if net, ok := u.child("networks"); ok {
		for _, ip := range net.Nodes {
			ips = append(ips, ip.text())
		}
	}
	sort.Strings(ips)
	want := []string{addr, "127.0.0.1", "::1"}
	sort.Strings(want)
	if strings.Join(ips, ",") != strings.Join(want, ",") {
		return []string{"ctrlz_migrator logs in from " + strings.Join(ips, ",") + "; want only " + strings.Join(want, ",") + " (the address of migrate-analytics and the loopback)"}
	}
	return nil
}

func backupFile(t *testing.T, rel ...string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(append([]string{repoRoot(t)}, rel...)...))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestBackupReach(t *testing.T) {
	if p := backupComposeProblems(realComposeText(t)); len(p) != 0 {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
}

func TestBackupPostgresSettings(t *testing.T) {
	text := realComposeText(t)
	if p := backupPostgresProblems(text, readDeploy(t, "postgres", "postgresql.conf"), readDeploy(t, "postgres", "pg_hba.conf")); len(p) != 0 {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
}

func TestBackupClickHouseSettings(t *testing.T) {
	s := loadCHSchema(t)
	p := backupClickHouseProblems(realComposeText(t), backupFile(t, "deploy", "compose", "clickhouse", "users.xml"), backupFile(t, "deploy", "compose", "clickhouse", "ctrlz.xml"), s.tableNames())
	if len(p) != 0 {
		t.Fatalf("%s", strings.Join(p, "\n"))
	}
}

// TestBackupHoldsNoIdentity (2): the host tool holds the public recipients and never an identity (9.3). `identity-N.txt` is the name
// `ctrlz backup keygen` writes, and an age identity starts with AGE-SECRET-KEY. Neither may be named where a server or a runner could
// pick it up: the Compose directory, the scripts, the hooks, the Dockerfiles. Go code and its tests are not read: the keygen is Go.
func TestBackupHoldsNoIdentity(t *testing.T) {
	root := repoRoot(t)
	for _, dir := range []string{"deploy", "scripts", ".githooks"} {
		_ = filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
			if err != nil || info.IsDir() || strings.HasSuffix(path, ".go") || info.Size() > 1<<20 {
				return nil
			}
			b, err := os.ReadFile(path)
			if err != nil {
				return nil
			}
			rel, _ := filepath.Rel(root, path)
			if p := backupIdentityProblemsOf(filepath.ToSlash(rel), string(b)); p != "" {
				t.Errorf("%s: %s", filepath.ToSlash(rel), p)
			}
			return nil
		})
	}
}

// backupHarness is the one script that plays the owner's offline machine: the end-to-end restore makes a key pair of its own on a
// throw-away CI runner and restores with it. It refuses to start anywhere else (backupHarnessGuard), so no server and no real identity
// meets it; for that file, and only while it holds the guard, the two names it needs are not judged.
const (
	backupHarness      = "scripts/compose-restore-e2e.sh"
	backupHarnessGuard = `[ "${CTRLZ_CI:-}" = 1 ] || fail "only on a CI runner`
)

// backupLab is the lab of a whole release (p6-ops 11.6). Its upgrade step runs `backup init`, which needs recipients, so the lab makes a
// key pair of its own on its client machine, a virtual machine of the lab that plays the owner's offline machine; only recipients.txt is
// carried to the panel. The exception is that one command line, which names the machine it runs on: the same words on another machine,
// a second use, and any name of an identity are still refused in that file.
//
// The line deletes the identities in the command that makes them. Nothing in the lab decrypts with them, and a later copy of the
// directory, or of one above it, names no identity and so could not be told apart here: there must be none to carry off.
const (
	backupLab       = "scripts/vmlab/steps.sh"
	backupLabKeygen = `vm client "rm -rf $RD/bk && $RD/ctrlz-host backup keygen --out-dir $RD/bk >/dev/null && rm -f $RD/bk/identity-*.txt"`
)

func backupIdentityProblemsOf(rel, text string) string {
	if rel == backupHarness && strings.Contains(text, backupHarnessGuard) {
		text = strings.NewReplacer("identity-1.txt", "", "keygen --out-dir", "").Replace(text)
	}
	if rel == backupLab {
		text = strings.Replace(text, backupLabKeygen, "", 1)
	}
	return backupIdentityProblems(text)
}

// The exception is one file with its guard, and two names: an identity itself is refused there too.
//
// Mutation: the exception by directory or by suffix, without the guard, or for the whole file.
func TestTheBackupHarnessExceptionIsNarrow(t *testing.T) {
	uses := "identity=$work/keys/identity-1.txt\nctrlz-host backup keygen --out-dir /out\n"
	guarded := backupHarnessGuard + " (CTRLZ_CI=1)\"\n" + uses
	if p := backupIdentityProblemsOf(backupHarness, guarded); p != "" {
		t.Fatalf("the harness is refused: %s", p)
	}
	for name, got := range map[string]string{
		"another script":        backupIdentityProblemsOf("scripts/host-backup.sh", guarded),
		"a script below deploy": backupIdentityProblemsOf("deploy/compose-restore-e2e.sh", guarded),
		"the harness unguarded": backupIdentityProblemsOf(backupHarness, uses),
		"an identity itself":    backupIdentityProblemsOf(backupHarness, guarded+"AGE-SECRET-KEY-1\n"),
		"another identity":      backupIdentityProblemsOf(backupHarness, guarded+"identity-0.txt\n"),
	} {
		if got == "" {
			t.Errorf("%s is let through", name)
		}
	}
}

// Mutation: the lab excused as a whole file, on any machine, or for the names of an identity.
func TestTheBackupLabExceptionIsOneLine(t *testing.T) {
	// The real script holds the line, or the exception is stale.
	if got := strings.Count(backupFile(t, "scripts", "vmlab", "steps.sh"), backupLabKeygen); got != 1 {
		t.Fatalf("%s holds the keygen line of the lab %d times, want once", backupLab, got)
	}
	line := "  " + backupLabKeygen + "\n"
	if p := backupIdentityProblemsOf(backupLab, line+"vm_get client \"$RD/bk/recipients.txt\" x\n"); p != "" {
		t.Fatalf("the lab's own key pair is refused: %s", p)
	}
	for name, got := range map[string]string{
		"another script":           backupIdentityProblemsOf("scripts/vmlab/vmlab.sh", line),
		"a second keygen":          backupIdentityProblemsOf(backupLab, line+line),
		"the keys on the panel":    backupIdentityProblemsOf(backupLab, strings.Replace(line, "vm client", "vm panel", 1)),
		"an identity carried over": backupIdentityProblemsOf(backupLab, line+"vm_get client \"$RD/bk/identity-1.txt\" x\n"),
		"an identity itself":       backupIdentityProblemsOf(backupLab, line+"AGE-SECRET-KEY-1\n"),
		"the identities kept":      backupIdentityProblemsOf(backupLab, strings.Replace(line, " && rm -f $RD/bk/identity-*.txt", "", 1)),
	} {
		if got == "" {
			t.Errorf("%s is let through", name)
		}
	}
}

func backupIdentityProblems(text string) string {
	for _, bad := range []string{"identity-0.txt", "identity-1.txt", "identity-N", "AGE-SECRET-KEY", "keygen --out-dir"} {
		if strings.Contains(text, bad) {
			return "names " + bad + ": the identities of the backup stay on the owner's offline media (p7-admin-ops 9.3)"
		}
	}
	return ""
}

// TestBackupLintsCanFail plants each break in the real text and requires the words of its own clause.
func TestBackupLintsCanFail(t *testing.T) {
	compose := realComposeText(t)
	conf, hba := readDeploy(t, "postgres", "postgresql.conf"), readDeploy(t, "postgres", "pg_hba.conf")
	usersXML, serverXML := backupFile(t, "deploy", "compose", "clickhouse", "users.xml"), backupFile(t, "deploy", "compose", "clickhouse", "ctrlz.xml")
	tables := loadCHSchema(t).tableNames()
	replace := func(s, old, repl string) string {
		if strings.Count(s, old) != 1 {
			t.Fatalf("the text %q occurs %d times in the real file", old, strings.Count(s, old))
		}
		return strings.Replace(s, old, repl, 1)
	}
	has := func(problems []string, want string) bool {
		return strings.Contains(strings.Join(problems, "\n"), want)
	}
	if p := backupComposeProblems(compose); len(p) != 0 {
		t.Fatalf("the real file is refused: %v", p)
	}

	// 1. Reach.
	addToWorker := func(entry string) string {
		return replace(compose, "      - artifacts:/var/lib/ctrlz/artifacts\n      - /srv/ctrlz/bundles:/srv/ctrlz/bundles\n", "      - artifacts:/var/lib/ctrlz/artifacts\n      - "+entry+"\n      - /srv/ctrlz/bundles:/srv/ctrlz/bundles\n")
	}
	for _, tc := range []struct{ name, text, want string }{
		{"the worker mounts walarchive", addToWorker("walarchive:/walarchive"), "only postgres may mount it"},
		{"the worker mounts the ClickHouse disk", addToWorker("backups:/backups:ro"), "only clickhouse may mount it"},
		{"the worker mounts the repository", addToWorker("/var/backups/ctrlz/repo:/repo:ro"), "the host tool alone reads /var/backups"},
		{"the worker mounts the keys of the backup", addToWorker("/etc/ctrlz/backup:/etc/ctrlz/backup:ro"), "the host tool alone reads /etc/ctrlz/backup"},
		{"the worker mounts the state of the host tool", addToWorker("/var/lib/ctrlz-ops:/ops"), "the host tool alone reads ctrlz-ops"},
		{"the worker mounts a Docker volume directory", addToWorker("/var/lib/docker/volumes:/v:ro"), "the host tool alone reads /var/lib/docker"},
		{"postgres mounts the staging read-only", replace(compose, "      - backup_staging:/backup-staging\n", "      - backup_staging:/backup-staging:ro\n"), "want the service postgres at /backup-staging and writable"},
		{"postgres mounts the queue elsewhere", replace(compose, "      - walarchive:/walarchive\n", "      - walarchive:/queue\n"), "want the service postgres at /walarchive"},
		{"postgres does not mount the queue", replace(compose, "      - walarchive:/walarchive\n", ""), "postgres does not mount the volume walarchive"},
		{"clickhouse does not mount the disk", replace(compose, "      - backups:/backups\n", ""), "clickhouse does not mount the volume backups"},
		{"clickhouse lacks the backup password", replace(compose, "clickhouse_janitor_password, clickhouse_backup_password]", "clickhouse_janitor_password]"), "clickhouse does not hold clickhouse_backup_password"},
		{"a service holds the backup password", replace(compose, "block_root_key, spool_key, clickhouse_ingest_password, spool_key_prev]", "block_root_key, spool_key, clickhouse_ingest_password, spool_key_prev, clickhouse_backup_password]"), "hub holds clickhouse_backup_password"},
		{"the volume is not declared", replace(compose, "  walarchive:\n", ""), "the volume walarchive is not declared"},
	} {
		if tc.text == compose {
			t.Fatalf("%s: the plant changed nothing", tc.name)
		}
		if p := backupComposeProblems(tc.text); !has(p, tc.want) {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, p)
		}
	}

	// 3. Postgres.
	for _, tc := range []struct{ name, compose, conf, hba, want string }{
		{"archive_mode off", compose, replace(conf, "archive_mode = on", "archive_mode = off"), hba, "archive_mode"},
		{"archive_command changed", compose, replace(conf, "archive_command = 'sh /ctrlz-postgres/archive.sh %p %f'", "archive_command = 'cp %p /tmp/%f'"), hba, "archive_command"},
		{"archive_timeout removed", compose, replace(conf, "archive_timeout = 60\n", ""), hba, "archive_timeout"},
		{"wal_keep_size removed", compose, replace(conf, "wal_keep_size = '1GB'\n", ""), hba, "wal_keep_size"},
		{"wal_level minimal", compose, replace(conf, "wal_level = replica", "wal_level = minimal"), hba, "wal_level"},
		{"archive_command on the command line", replace(compose, "      - config_file=/etc/postgresql/postgresql.conf\n", "      - config_file=/etc/postgresql/postgresql.conf\n      - -c\n      - archive_mode=off\n"), conf, hba, "the postgres command line sets archive_mode=off"},
		{"archive.sh not mounted", replace(compose, "      - ./postgres/archive.sh:/ctrlz-postgres/archive.sh:ro\n", ""), conf, hba, "does not mount archive.sh"},
		{"no replication line", compose, conf, replace(hba, "local   replication postgres", "local   all         postgres"), "pg_hba.conf has the replication lines"},
		{"a replication line for the network", compose, conf, hba + "host    replication all  all  scram-sha-256\n", "pg_hba.conf has the replication lines"},
		{"a replication line for another role", compose, conf, hba + "local   replication ctrlz_admin  scram-sha-256\n", "pg_hba.conf has the replication lines"},
	} {
		if tc.compose == compose && tc.conf == conf && tc.hba == hba {
			t.Fatalf("%s: the plant changed nothing", tc.name)
		}
		if p := backupPostgresProblems(tc.compose, tc.conf, tc.hba); !has(p, tc.want) {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, p)
		}
	}
	if p := backupPostgresProblems(compose, conf, hba); len(p) != 0 {
		t.Fatalf("the real postgres files are refused: %v", p)
	}

	// 4. ClickHouse.
	if p := backupClickHouseProblems(compose, usersXML, serverXML, tables); len(p) != 0 {
		t.Fatalf("the real ClickHouse files are refused: %v", p)
	}
	for _, tc := range []struct{ name, compose, users, server, want string }{
		{"a SELECT grant", compose, replace(usersXML, "<query>GRANT BACKUP ON ctrlz.counts_5m</query>", "<query>GRANT BACKUP ON ctrlz.counts_5m</query><query>GRANT SELECT ON ctrlz.counts_5m</query>"), serverXML, "ctrlz_backup holds"},
		{"dns_raw is backed up", compose, replace(usersXML, "<query>GRANT BACKUP ON ctrlz.agg_geo</query>", "<query>GRANT BACKUP ON ctrlz.agg_geo</query><query>GRANT BACKUP ON ctrlz.dns_raw</query>"), serverXML, "ctrlz_backup holds"},
		{"a table is missing", compose, replace(usersXML, "        <query>GRANT BACKUP ON ctrlz.agg_geo</query>\n", ""), serverXML, "ctrlz_backup holds"},
		{"the whole database", compose, replace(usersXML, "<query>GRANT BACKUP ON ctrlz_meta.*</query>", "<query>GRANT BACKUP ON ctrlz_meta.*</query><query>GRANT BACKUP ON ctrlz.*</query>"), serverXML, "ctrlz_backup holds"},
		{"the whole network", compose, replace(usersXML, "<networks><ip>127.0.0.1</ip><ip>::1</ip></networks>", "<networks><ip>::/0</ip></networks>"), serverXML, "the loopback only"},
		{"another user may back up", compose, replace(usersXML, "<query>GRANT SELECT ON ctrlz.agg_reason</query>\n      </grants>\n    </ctrlz_preview>", "<query>GRANT BACKUP ON ctrlz.agg_reason</query>\n      </grants>\n    </ctrlz_preview>"), serverXML, "only ctrlz_backup may back up"},
		{"the write grant is missing", compose, replace(usersXML, "        <query>GRANT WRITE ON DISK</query>\n", ""), serverXML, "ctrlz_backup holds"},
		{"the migrator logs in from anywhere", compose, replace(usersXML, "<ip>10.213.77.203</ip><ip>127.0.0.1</ip><ip>::1</ip>", "<ip>::/0</ip>"), serverXML, "ctrlz_migrator logs in from"},
		{"the migrator keeps a stale address", compose, replace(usersXML, "<ip>10.213.77.203</ip>", "<ip>10.213.77.204</ip>"), serverXML, "ctrlz_migrator logs in from"},
		{"the migrator cannot restore from the loopback", compose, replace(usersXML, "<ip>10.213.77.203</ip><ip>127.0.0.1</ip><ip>::1</ip>", "<ip>10.213.77.203</ip>"), serverXML, "ctrlz_migrator logs in from"},
		{"migrate-analytics has no fixed address", replace(compose, "        ipv4_address: 10.213.77.203\n", ""), usersXML, serverXML, "has no fixed address"},
		{"client.sh is not mounted", replace(compose, "      - ./clickhouse/client.sh:/ctrlz-clickhouse/client.sh:ro\n", ""), usersXML, serverXML, "does not mount client.sh"},
		{"the migrator cannot read the disk", compose, replace(usersXML, "        <query>GRANT READ ON DISK</query>\n", ""), serverXML, "ctrlz_migrator lacks GRANT READ ON DISK"},
		{"another user reads the disk", compose, replace(usersXML, "<query>GRANT SELECT ON ctrlz.agg_reason</query>\n      </grants>\n    </ctrlz_preview>", "<query>GRANT READ ON DISK</query>\n      </grants>\n    </ctrlz_preview>"), serverXML, "only ctrlz_migrator may restore from a disk"},
		{"the backup user reads the disk", compose, replace(usersXML, "<query>GRANT WRITE ON DISK</query>", "<query>GRANT WRITE ON DISK</query><query>GRANT READ ON DISK</query>"), serverXML, "it writes backups and never reads one back"},
		{"another user holds read and write on the disk", compose, replace(usersXML, "<query>GRANT SELECT ON ctrlz.agg_reason</query>\n      </grants>\n    </ctrlz_preview>", "<query>GRANT READ, WRITE ON DISK</query>\n      </grants>\n    </ctrlz_preview>"), serverXML, "only ctrlz_migrator may restore from a disk"},
		{"another user holds the sources right", compose, replace(usersXML, "<query>GRANT SELECT ON ctrlz.agg_reason</query>\n      </grants>\n    </ctrlz_preview>", "<query>GRANT SOURCES ON DISK</query>\n      </grants>\n    </ctrlz_preview>"), serverXML, "only ctrlz_migrator may restore from a disk"},
		{"the migrator writes the disk", compose, replace(usersXML, "<query>GRANT READ ON DISK</query>", "<query>GRANT READ ON DISK</query><query>GRANT WRITE ON DISK</query>"), serverXML, "READ ON DISK is the one disk right it holds"},
		{"the backup user holds a combined disk grant", compose, replace(usersXML, "<query>GRANT WRITE ON DISK</query>", "<query>GRANT READ, WRITE ON DISK</query>"), serverXML, "WRITE is the one disk right it holds"},
		{"the copy pool is not sized", compose, usersXML, replace(serverXML, "<backup_threads>2</backup_threads>", ""), "backup_threads"},
		{"another disk", compose, usersXML, replace(serverXML, "<allowed_disk>backups</allowed_disk>", "<allowed_disk>default</allowed_disk>"), "backups.allowed_disk"},
		{"an allowed path", compose, usersXML, replace(serverXML, "<allowed_disk>backups</allowed_disk>", "<allowed_disk>backups</allowed_disk><allowed_path>/tmp/</allowed_path>"), "allowed_path is set"},
		{"the disk elsewhere", compose, usersXML, replace(serverXML, "<path>/backups/</path>", "<path>/var/lib/clickhouse/backups/</path>"), "has the path"},
		{"no backups section", compose, usersXML, replace(serverXML, "  <backups>\n    <allowed_disk>backups</allowed_disk>\n  </backups>\n", ""), "no <backups> section"},
		{"a second disk", compose, usersXML, replace(serverXML, "      </backups>\n    </disks>", "      </backups>\n      <extra><type>local</type><path>/x/</path></extra>\n    </disks>"), "the only one this file adds"},
		{"the volume not mounted at the path", replace(compose, "      - backups:/backups\n", "      - backups:/other\n"), usersXML, serverXML, "does not mount the volume backups at the path"},
	} {
		if tc.compose == compose && tc.users == usersXML && tc.server == serverXML {
			t.Fatalf("%s: the plant changed nothing", tc.name)
		}
		if p := backupClickHouseProblems(tc.compose, tc.users, tc.server, tables); !has(p, tc.want) {
			t.Errorf("%s: no problem says %q; got %v", tc.name, tc.want, p)
		}
	}

	// 2. Identity.
	for _, bad := range []string{"cp identity-0.txt /root", "AGE-SECRET-KEY-1ABC", "ctrlz backup keygen --out-dir /srv"} {
		if backupIdentityProblems(bad) == "" {
			t.Errorf("%q passed the identity lint", bad)
		}
	}
	if backupIdentityProblems("ctrlz backup recipients recipients.txt") != "" {
		t.Error("the public recipients file was refused")
	}
}

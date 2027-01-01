package hostops

// `ctrlz adopt check` (p7-panel-convert 3): every precondition of the conversion of the hand-made panel that can be judged without
// changing anything, each with one word. It reports all of them and does not stop at the first: it is run days before the night, and one
// repair a run would take one night each. What it can not read it refuses, with the word of the precondition it was reading for.
//
// The live panel serves users while this runs, so nothing here writes: files are only read, the programs are asked questions
// (TestAdoptCheckOnlyReads holds the calls), and `nft` gets the rendered table with -c alone. The schema of the database
// (precondition 13) is not judged here: it needs a migrated copy, which is the rehearsal of `prepare`.

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	chmigrations "github.com/Kup1ng/CtrlZ-Panel/migrations/clickhouse"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/adoptscript"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// AdoptRefused is the exit code of `adopt check` and `prepare` when a precondition does not hold.
const AdoptRefused = 9

// The words of the refusals. An open restore or adopt run and a held host lock are refused before these, by the command's guard.
const (
	AdoptLeftover          = "leftover"
	AdoptEngineMissing     = "engine_missing"
	AdoptEngineForeign     = "engine_foreign"
	AdoptDaemonJSON        = "daemon_json"
	AdoptPackageMissing    = "package_missing"
	AdoptMemory            = "memory"
	AdoptProfile           = "profile"
	AdoptDisk              = "disk"
	AdoptRenewScript       = "renew_script_differs"
	AdoptArchiveInvalid    = "archive_invalid"
	AdoptToolMismatch      = "tool_mismatch"
	AdoptRootInvalid       = "root_invalid"
	AdoptGrantMismatch     = "grant_mismatch"
	AdoptCHData            = "chdata_not_shareable"
	AdoptNodeDisconnected  = "node_disconnected"
	AdoptNodeSourceUnknown = "node_source_unknown"
	AdoptSSHPort           = "ssh_port"
	AdoptEnrolmentOpen     = "enrolment_open"
	AdoptChronyDiffers     = "chrony_differs"
	AdoptChronyAllow       = "chrony_allow"
	AdoptUpgradeOpen       = "upgrade_open"
	AdoptUnitFailed        = "unit_failed"
	AdoptUnitInactive      = "unit_inactive"
	AdoptInputsUnreadable  = "inputs_unreadable"
	AdoptResolverMissing   = "resolver_missing"
	AdoptRouterMissing     = "router_missing"
	AdoptFirewallInvalid   = "firewall_invalid"
	AdoptStackDown         = "stack_down"
	AdoptVolumeMissing     = "volume_missing"
	AdoptSecretMissing     = "secret_missing"
	AdoptSecretEmpty       = "secret_empty"
	AdoptSecretFile        = "secret_file"
	AdoptSecretsTarget     = "secrets_target"
	AdoptHubPin            = "hub_pin"
	AdoptNodeCA            = "node_ca"
	AdoptEnvUnknown        = "env_unknown"
	AdoptDBForeign         = "db_foreign"
	AdoptCHForeign         = "chdata_foreign"
	// AdoptHostFile is a host file that the copy of the window (4.1) could not take.
	AdoptHostFile = "host_file"
)

// adoptMinMemKiB is the floor of precondition 9, the floor of an install as well. The .env must run small, whose ceilings run on this
// host today.
const adoptMinMemKiB = hostcheck.MiniMinMemKiB

// adoptRequiredUnits are the units of the hand-made host layer, and of the two services under it, that must be at work: the way back
// starts them again, and a panel whose firewall or certificate timer is already off is not the one this conversion was designed for.
func adoptRequiredUnits() []string {
	return []string{"docker.service", "chrony.service", "ctrlz-firewall.service", "ctrlz-firewall.timer", "ctrlz-acme-renew.timer"}
}

// adoptServices are the services of the old stack that stay up.
func adoptServices() []string {
	return []string{"admin", "api", "caddy", "clickhouse", "hub", "postgres", "valkey-admin", "valkey-api", "web-admin", "web-panel", "worker"}
}

// adoptPlaces are the eight volumes of 4.3 that are set aside and copied; chdata and hub_spool are shared by both sides.
func adoptPlaces() []string {
	return []string{"pgdata", "valkey_api_data", "valkey_admin_data", "caddy_data", "caddy_config", "hub_public", "api_spool", "artifacts"}
}

// adoptPreSuffix ends the name of a volume directory that a conversion set aside.
const adoptPreSuffix = ".pre-adopt"

// AdoptHostPaths are the places `adopt check` reads.
type AdoptHostPaths struct {
	// Opt is /opt/ctrlz: the old tree, its secrets and its .env, and the link `current` once a release is in use.
	Opt string
	// Etc is /etc/ctrlz (the hand-made firewall.nft), Trust its trust directory, Secrets where the release keeps the secrets.
	Etc, Trust, Secrets string
	// Srv is /srv/ctrlz, Ops /var/lib/ctrlz-ops (adopt.json, upgrade.json), Proc /proc.
	Srv, Ops, Proc string
	// ChronyConf is chrony.conf and ChronyDir the confdir that holds the allow files of the nodes.
	ChronyConf, ChronyDir string
	DaemonJSON            string
	// RenewScript is the certificate renewal script of the web side, which is put on the host by hand.
	RenewScript string
	// Scratch is the directory in /run of a rehearsal of `prepare`.
	Scratch string
}

// DefaultAdoptHostPaths are the real places.
func DefaultAdoptHostPaths() AdoptHostPaths {
	return AdoptHostPaths{
		Opt: "/opt/ctrlz", Etc: "/etc/ctrlz", Trust: "/etc/ctrlz/trust", Secrets: "/srv/ctrlz/secrets", Srv: "/srv/ctrlz",
		Ops: DefaultAdoptDir, Proc: "/proc", ChronyConf: "/etc/chrony/chrony.conf", ChronyDir: "/etc/chrony/ctrlz-nodes.d",
		DaemonJSON: "/etc/docker/daemon.json", Scratch: "/run/ctrlz-adopt-scratch", RenewScript: "/usr/local/sbin/ctrlz-acme-renew",
	}
}

// AdoptCheckEnv is what `adopt check` reads from outside, replaced in tests.
type AdoptCheckEnv struct {
	Run   Runner
	Paths AdoptHostPaths
	// Host are the places of the release layout, as `install` writes them. The window writes them, and `check` reads the ones that
	// hold something already, which the window copies first.
	Host InstallPaths
	Now  func() time.Time
	// MemKiB is the host's memory.
	MemKiB int64
	// Disk gives the free bytes of the file system of a path.
	Disk func(path string) (free, total uint64, err error)
	// Interfaces lists the interface names that exist now.
	Interfaces func() ([]string, error)
	// SecretsPublic derives the public halves of policy_key and catalog_key of a secrets directory.
	SecretsPublic func(secretsDir string) (policy, catalog ed25519.PublicKey, err error)
	AllowLab      bool
}

// AdoptRefusal is one precondition that does not hold: its word and what a person needs to repair it. No secret is in either.
type AdoptRefusal struct{ Word, Detail string }

// AdoptReport is what a check found.
type AdoptReport struct {
	// Adopted says the panel runs a release already: nothing else was asked, and the command ends with 0.
	Adopted    bool
	Release    string
	AdoptedAt  string
	Refused    []AdoptRefusal
	Notes      []string
	BelowFloor bool
	// ArchiveSHA256 is that of FILE, once it verified.
	ArchiveSHA256 string
	// FailedBaseline are the failed units that are not the panel's: check 9 of the window compares with them.
	FailedBaseline []string
	// Peers are the addresses the nodes dial from, as text (7).
	Peers []string
	// HostFile is the firewall.conf derived from the live state (5.1 step 4).
	HostFile string
	// NodeFile is the node file the new worker would write from the rows, and Gate what the window's gate lets through (6.2): the
	// takeover puts the first in place and the gate is written from the second.
	NodeFile *hostfw.File
	Gate     GateInput
}

func (r *AdoptReport) refuse(word, detail string) {
	r.Refused = append(r.Refused, AdoptRefusal{Word: word, Detail: detail})
}

func (r *AdoptReport) note(detail string) { r.Notes = append(r.Notes, detail) }

// adoptRun carries what one check learns for the checks after it.
type adoptRun struct {
	ctx context.Context
	env AdoptCheckEnv
	p   AdoptHostPaths
	r   *AdoptReport

	containers map[string]adoptContainer
	volumes    map[string]adoptVolume
	files      map[string][]byte // the files of the release that the checks compare with
	env3       adoptResolvers
	sets       adoptSets
}

type adoptContainer struct{ state, health, image string }

type adoptVolume struct {
	kib   int64 // -1 when the size was not read
	point string
}

// AdoptCheck judges the preconditions for the release archive. It changes nothing.
func AdoptCheck(ctx context.Context, env AdoptCheckEnv, archive string) *AdoptReport {
	c := &adoptRun{ctx: ctx, env: env, p: env.Paths, r: &AdoptReport{}, files: map[string][]byte{}}
	if c.adopted() {
		return c.r
	}
	c.scratch()
	c.upgradeOpen()
	c.packages()
	c.memory()
	c.sshPort()
	c.units()
	c.stack()
	c.volumeFacts()
	c.secrets()
	c.archive(archive)
	c.environment()
	c.disk(archive)
	c.chdata()
	c.chAccess()
	c.firewallInputs()
	c.nodes()
	c.firewall()
	c.chrony()
	c.renewScript()
	c.hostFiles()
	c.databaseForeign()
	c.hold()
	return c.r
}

// adopted is precondition 7: a release in use means the conversion is over. A second conversion must not start. Only a link that is
// there says so: any other error must not end the command with "nothing to do" on a panel that was never converted.
func (c *adoptRun) adopted() bool {
	link := filepath.Join(c.p.Opt, "current")
	switch _, err := os.Lstat(link); {
	case errors.Is(err, fs.ErrNotExist):
		return false
	case err != nil:
		c.r.refuse(AdoptLeftover, link+" can not be looked at, so whether this panel was converted is not known")
		return false
	}
	c.r.Adopted = true
	f := AdoptStore{Dir: c.p.Ops}.Load()
	c.r.Release, c.r.AdoptedAt = f.State.Release, f.State.FinishedAt
	return true
}

// scratch says that a rehearsal left its copy of the database behind. `check` removes nothing: its timer does, and so does the next
// `prepare` before it does anything.
func (c *adoptRun) scratch() {
	if _, err := os.Lstat(c.p.Scratch); err == nil {
		c.r.note("the scratch of an earlier rehearsal is still there (" + c.p.Scratch + "); `adopt prepare` removes it first")
	}
}

// script runs one read verb of host-adopt.sh.
func (c *adoptRun) script(verb string) (string, error) {
	b, err := c.env.Run.Run(c.ctx, "sh", "-c", string(adoptscript.Text()), adoptscript.Name, verb)
	return string(b), err
}

func (c *adoptRun) upgradeOpen() {
	st, err := UpgradeStateStore{Dir: c.p.Ops}.Read()
	switch {
	case err != nil:
		c.r.refuse(AdoptUpgradeOpen, "upgrade.json does not read")
	case st != nil && !st.Ended:
		c.r.refuse(AdoptUpgradeOpen, "an upgrade or rollback run has not ended")
	}
}

// packages is precondition 8. `adopt` installs nothing, so what is missing now would be missing in the window.
func (c *adoptRun) packages() {
	out, err := c.env.Run.Run(c.ctx, "dpkg-query", "-W", "-f", "${Package} ${Status}\n")
	if err != nil {
		c.r.refuse(AdoptPackageMissing, "the installed packages were not listed")
	} else {
		text := string(out)
		for _, f := range InstalledPackages(text, hostcheck.ForeignEngines()) {
			c.r.refuse(AdoptEngineForeign, "the package "+f+" is installed")
		}
		for _, w := range []struct{ name, word string }{
			{"docker-ce", AdoptEngineMissing}, {"docker-compose-plugin", AdoptEngineMissing}, {"chrony", AdoptPackageMissing}, {"nftables", AdoptPackageMissing},
		} {
			if len(InstalledPackages(text, []string{w.name})) == 0 {
				c.r.refuse(w.word, "the package "+w.name+" is not installed")
			}
		}
	}
	b, err := readCapped(c.p.DaemonJSON, 64<<10)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil || !bytes.Equal(b, DaemonJSON()):
		c.r.refuse(AdoptDaemonJSON, c.p.DaemonJSON+" is not the file of an install")
	}
}

// memory is precondition 9. The profile half of it is judged with the .env.
func (c *adoptRun) memory() {
	if c.env.MemKiB < adoptMinMemKiB {
		c.r.refuse(AdoptMemory, fmt.Sprintf("the host has %d MiB of memory and needs %d MiB", c.env.MemKiB>>10, adoptMinMemKiB>>10))
		return
	}
	if c.env.MemKiB < hostcheck.MinMemKiB {
		c.r.BelowFloor = true
		c.r.note(fmt.Sprintf("below the floor of the profile small: %d MiB of memory, small begins at %d MiB", c.env.MemKiB>>10, int64(hostcheck.MinMemKiB)>>10))
	}
}

// sshPort is the SSH half of precondition 14: the new table opens 22 and no other port, so sshd must be there and nowhere else, now and
// after the next boot. ReadSSHPorts says where it listens or is told to; /proc says that something does listen on 22 now.
func (c *adoptRun) sshPort() {
	ssh, err := ReadSSHPorts(c.ctx, c.env.Run)
	if err != nil {
		c.r.note("the SSH configuration was not read, so TCP 22 is assumed to be the only SSH port; the new firewall opens no other")
	} else {
		reason := hostcheck.SSHPortReason(ssh.Ports, ssh.Source)
		if reason == "" {
			reason = hostcheck.SSHConfigReason(ssh.ConfigPorts)
		}
		if reason != "" {
			c.r.refuse(AdoptSSHPort, reason)
			return
		}
		if ssh.ConfigUnread {
			c.r.note("sshd's configuration was not read (`sshd -T` failed): only what ssh.socket listens on now was checked, and the new firewall opens TCP 22 alone")
		}
	}
	for _, name := range []string{"net/tcp", "net/tcp6"} {
		b, err := os.ReadFile(filepath.Join(c.p.Proc, name))
		if err == nil && slices.Contains(ParseListening(string(b), true), 22) {
			return
		}
	}
	c.r.refuse(AdoptSSHPort, "nothing listens on TCP 22, the only SSH port the new firewall opens")
}

// units is precondition 16's failed units, and the units of the old host layer.
func (c *adoptRun) units() {
	out, err := c.env.Run.Run(c.ctx, "systemctl", "list-units", "--failed", "--all", "--plain", "--no-legend", "--no-pager")
	if err != nil {
		c.r.refuse(AdoptUnitFailed, "the failed units were not listed")
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		name := f[0]
		if strings.HasPrefix(name, "ctrlz-") || strings.HasPrefix(name, "docker") || strings.HasPrefix(name, "chrony") {
			c.r.refuse(AdoptUnitFailed, "the unit "+name+" has failed")
			continue
		}
		c.r.FailedBaseline = append(c.r.FailedBaseline, name)
		c.r.note("a failed unit that is not the panel's, kept as the baseline: " + name)
	}
	for _, u := range adoptRequiredUnits() {
		if _, err := c.env.Run.Run(c.ctx, "systemctl", "is-active", "--quiet", u); err != nil {
			c.r.refuse(AdoptUnitInactive, "the unit "+u+" is not active")
		}
	}
}

// stack reads the containers of the old project. The database, ClickHouse and the hub are asked questions below, and a way back into a
// stack that was not whole before could not tell its own damage from the old one.
func (c *adoptRun) stack() {
	c.containers = map[string]adoptContainer{}
	out, err := c.script("stack")
	if err != nil {
		c.r.refuse(AdoptStackDown, "the containers were not listed")
		return
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Split(strings.TrimSpace(line), "|")
		if len(f) == 4 {
			c.containers[f[0]] = adoptContainer{state: f[1], health: f[2], image: f[3]}
		}
	}
	for _, s := range adoptServices() {
		got, ok := c.containers[s]
		if !ok || got.state != "running" || (got.health != "" && got.health != "healthy") {
			c.r.refuse(AdoptStackDown, "the service "+s+" is not running and healthy")
		}
	}
}

// volumeFacts is precondition 7's second half: every volume of 4.3 is there and none has been set aside already.
func (c *adoptRun) volumeFacts() {
	c.volumes = map[string]adoptVolume{}
	out, err := c.script("volumes")
	if err != nil {
		c.r.refuse(AdoptVolumeMissing, "the volumes were not listed")
		return
	}
	for _, line := range strings.Split(out, "\n") {
		f := strings.SplitN(strings.TrimRight(line, "\r"), "|", 3)
		if len(f) != 3 || f[2] == "" {
			continue
		}
		kib, err := strconv.ParseInt(f[1], 10, 64)
		if err != nil || kib < 0 {
			kib = -1
		}
		c.volumes[f[0]] = adoptVolume{kib: kib, point: f[2]}
	}
	for _, name := range append(adoptPlaces(), "chdata", "hub_spool") {
		v, ok := c.volumes[name]
		if !ok {
			c.r.refuse(AdoptVolumeMissing, "the volume ctrlz_"+name+" is not there")
			continue
		}
		if !slices.Contains(adoptPlaces(), name) {
			continue
		}
		dir := v.point
		if name == "pgdata" {
			// The window's script refuses a link here (`place`), and the look below would go through it: PostgreSQL runs through
			// one as well, so only this finds it while the old panel still serves.
			if st, err := os.Lstat(filepath.Join(v.point, "18")); err == nil && st.Mode()&os.ModeSymlink != 0 {
				c.r.refuse(AdoptVolumeMissing, "the directory of the database is a link")
				continue
			}
			dir = filepath.Join(v.point, "18", "docker")
		}
		if st, err := os.Lstat(dir); err != nil || !st.IsDir() {
			c.r.refuse(AdoptVolumeMissing, "the data directory of ctrlz_"+name+" is not a directory")
		}
		if _, err := os.Lstat(dir + adoptPreSuffix); !errors.Is(err, fs.ErrNotExist) {
			c.r.refuse(AdoptLeftover, dir+adoptPreSuffix+" exists: an earlier conversion left it, look before anything runs")
		}
	}
}

// adoptReleaseFiles are the files of the archive the checks compare the live host with. A release without one of them would pass the
// comparison it is for by having nothing to compare, so each is required.
func adoptReleaseFiles() []string {
	return []string{"release.json", "deploy/compose/docker-compose.yml", "deploy/compose/release.yml", "deploy/compose/.env.example",
		"deploy/compose/profiles/small.env", "deploy/compose/profiles/standard.env", "deploy/chrony/panel.conf", adoptRenewSource}
}

// adoptRenewSource is the certificate renewal script of the release, the one that serves both layouts.
const adoptRenewSource = "deploy/host/ctrlz-acme-renew"

// renewScript holds the installed renewal script to the release's. The finish enables its timer again, and a script of an earlier
// version works on the old tree alone: it would renew through the old Compose file, and after `cleanup` not at all, which shows only
// when the web certificate has expired. It is a copy made by hand, so it can be forgotten.
func (c *adoptRun) renewScript() {
	want, ok := c.files[adoptRenewSource]
	if !ok {
		return // the archive is refused already
	}
	if have, err := readCapped(c.p.RenewScript, 1<<20); err != nil || !bytes.Equal(have, want) {
		c.r.refuse(AdoptRenewScript, c.p.RenewScript+" is not the script of this release (deploy/host/ctrlz-acme-renew): install it first")
	}
}

// adoptHostTool is the path of the host tool in a panel release (release.BuildPanel).
const adoptHostTool = "host/ctrlz"

type adoptBuffer struct{ bytes.Buffer }

func (*adoptBuffer) Close() error { return nil }

// adoptSink takes the bytes of a file of the archive that is not held.
type adoptSink struct{ io.Writer }

func (adoptSink) Close() error { return nil }

// archive is precondition 11: the installed root is kept, its two online grants name this host's keys, and FILE verifies under it,
// every byte. Only the few files the checks compare with are held, in memory: check leaves nothing on the disk.
func (c *adoptRun) archive(path string) {
	root, err := trust.ReadRootFile(filepath.Join(c.p.Trust, trust.RootFile))
	if err != nil {
		c.r.refuse(AdoptRootInvalid, "the installed root.json does not read")
		return
	}
	if trust.CheckNotLab(root, c.env.AllowLab) != nil {
		c.r.refuse(AdoptRootInvalid, "the installed root holds lab keys")
		return
	}
	policy, catalog, err := c.env.SecretsPublic(filepath.Join(c.p.Opt, "secrets"))
	switch {
	case err != nil:
		c.r.refuse(AdoptGrantMismatch, "policy_key or catalog_key does not read")
	default:
		if !trust.GrantHas(root, signv1.Role_ROLE_POLICY, policy) {
			c.r.refuse(AdoptGrantMismatch, "the root's policy grant does not name this host's policy_key")
		}
		if !trust.GrantHas(root, signv1.Role_ROLE_CATALOG, catalog) {
			c.r.refuse(AdoptGrantMismatch, "the root's catalog grant does not name this host's catalog_key")
		}
	}
	// A FIFO at the name would block the open for ever.
	if st, err := os.Stat(path); err != nil || !st.Mode().IsRegular() {
		c.r.refuse(AdoptArchiveInvalid, "the release file is not a readable file")
		return
	}
	f, err := os.Open(path)
	if err != nil {
		c.r.refuse(AdoptArchiveInvalid, "the release file is not readable")
		return
	}
	defer f.Close()
	held := map[string]*adoptBuffer{}
	sum, tool := sha256.New(), sha256.New()
	hasTool := false
	_, err = manifest.ReadArchive(io.TeeReader(f, sum), root, signv1.Kind_KIND_PANEL, c.env.Now().Unix(), func(signv1.Kind) uint64 { return 0 },
		func(name string, size uint64) (io.WriteCloser, error) {
			if slices.Contains(adoptReleaseFiles(), name) && size <= 1<<20 {
				held[name] = &adoptBuffer{}
				return held[name], nil
			}
			if name == adoptHostTool {
				hasTool = true
				return adoptSink{tool}, nil
			}
			return adoptSink{io.Discard}, nil
		})
	if err != nil {
		c.r.refuse(AdoptArchiveInvalid, classify(err))
		return
	}
	for name, b := range held {
		c.files[name] = b.Bytes()
	}
	c.r.ArchiveSHA256 = hex.EncodeToString(sum.Sum(nil))
	for _, name := range adoptReleaseFiles() {
		if _, ok := c.files[name]; !ok {
			c.r.refuse(AdoptArchiveInvalid, "the release has no "+name)
		}
	}
	if !hasTool {
		c.r.refuse(AdoptArchiveInvalid, "the release has no "+adoptHostTool)
	} else {
		c.sameTool(tool.Sum(nil))
	}
	var info release.ReleaseInfo
	if json.Unmarshal(c.files["release.json"], &info) != nil || info.Release == "" {
		c.r.refuse(AdoptArchiveInvalid, "the release has no release.json that names its version")
		return
	}
	c.r.Release = info.Release
}

// sameTool holds this binary to the one the release carries. The list of secret names, the ClickHouse migrations (12) and the way the
// .env is judged are compiled in: an older or a newer tool would judge FILE by lists that are not FILE's.
func (c *adoptRun) sameTool(want []byte) {
	f, err := os.Open(filepath.Join(c.p.Proc, "self", "exe"))
	if err != nil {
		c.r.refuse(AdoptToolMismatch, "this tool's own file was not read")
		return
	}
	defer f.Close()
	have := sha256.New()
	if _, err := io.Copy(have, f); err != nil || !bytes.Equal(have.Sum(nil), want) {
		c.r.refuse(AdoptToolMismatch, "this tool is not the one of the release: take "+adoptHostTool+" out of FILE and run that")
	}
}

// disk is precondition 10: three times the archive (the file, the unpacked tree and the images in Docker), twice the database (the copy
// and what the migrations write), the small volumes once and 4 GiB.
func (c *adoptRun) disk(archive string) {
	st, err := os.Stat(archive)
	if err != nil {
		return // the archive's refusal says so
	}
	need := uint64(3*st.Size()) + 4<<30
	pg := adoptVolume{kib: -1}
	for _, name := range adoptPlaces() {
		v, ok := c.volumes[name]
		if !ok || v.kib < 0 {
			c.r.refuse(AdoptDisk, "the size of ctrlz_"+name+" was not read")
			return
		}
		times := uint64(1)
		if name == "pgdata" {
			times, pg = 2, v
		}
		need += times * uint64(v.kib) << 10
	}
	// The release lands on the file system of /opt and the copies on that of the volumes; both must have the room.
	for _, dir := range []string{c.p.Opt, pg.point} {
		free, _, err := c.env.Disk(dir)
		if err != nil {
			c.r.refuse(AdoptDisk, "the free space of "+dir+" was not read")
			return
		}
		if free < need {
			c.r.refuse(AdoptDisk, fmt.Sprintf("%s has %d MiB free and the conversion needs %d MiB", dir, free>>20, need>>20))
			return
		}
	}
}

// adoptCHExpand are the ClickHouse migrations of a release that may be above the version of the live data (precondition 12). The data
// is shared and nothing is undone on the way back, so each one was read and found to change only how the views write what is inserted:
// the old stack's inserts, reads and `migrate-analytics` go on over it (TestClickHouseAdoptExpandOnOldData, and the adopt-ch-expand
// check of the lab with the old binaries). A migration gets in by such a review, never by its `ctrlz:expand` mark: a new one refuses
// the conversion until then. 0004 is P5 5.6: four views are each dropped and made again under their name, and a row of an older hub
// is written as before.
//
// Between a DROP and its CREATE a row inserted into dns_raw is left out of that rollup for good, so no hub may run while such a
// migration does. In the window none can: the old stack is down before `migrate-analytics` and the new apps start after it
// (p7-panel-convert 6.3). A run cut inside it leaves a view missing, which the old release does not know to make again, so the way
// back has to make it before the old hub starts (p7-panel-convert 10).
func adoptCHExpand() []int64 { return []int64{4} }

// chdata is precondition 12: ClickHouse's data is not copied, so both sides must be able to run on it. The same server image, and no
// migration of the release above the version of the live data but the reviewed ones of adoptCHExpand.
func (c *adoptRun) chdata() {
	compose, ok := c.files["deploy/compose/docker-compose.yml"]
	if ok {
		pin := regexp.MustCompile(`clickhouse/clickhouse-server:[^\s@]+@(sha256:[0-9a-f]{64})`).FindSubmatch(compose)
		_, live, _ := strings.Cut(c.containers["clickhouse"].image, "@")
		switch {
		case pin == nil:
			c.r.refuse(AdoptCHData, "the release pins no ClickHouse image by digest")
		case live != string(pin[1]):
			c.r.refuse(AdoptCHData, "the running ClickHouse is not the image of the release")
		}
	}
	out, err := c.script("ch-version")
	live, perr := strconv.ParseInt(strings.TrimSpace(out), 10, 64)
	if err != nil || perr != nil {
		c.r.refuse(AdoptCHData, "the version of the ClickHouse data was not read")
		return
	}
	have, err := adoptCHVersions()
	if err != nil {
		c.r.refuse(AdoptCHData, "the ClickHouse migrations of this tool were not listed")
		return
	}
	for _, v := range have {
		switch {
		case v <= live:
		case slices.Contains(adoptCHExpand(), v):
			c.r.note(fmt.Sprintf("ClickHouse migration %d is applied to the live data in the window and stays after a way back: it remakes views and changes no table", v))
		default:
			c.r.refuse(AdoptCHData, fmt.Sprintf("the live data is at ClickHouse migration %d and the release has %d, which is not reviewed to run under the old stack", live, v))
		}
	}
}

// adoptCHVersions are the ClickHouse migrations this binary carries, lowest first. The archive holds none as a file, so this is why
// sameTool holds the binary to the release's.
func adoptCHVersions() ([]int64, error) {
	entries, err := fs.ReadDir(chmigrations.Migrations, ".")
	if err != nil {
		return nil, err
	}
	var all []int64
	for _, e := range entries {
		n, _, ok := strings.Cut(e.Name(), "_")
		v, err := strconv.ParseInt(n, 10, 64)
		if !ok || err != nil {
			return nil, errors.New("a migration has no number")
		}
		all = append(all, v)
	}
	slices.Sort(all)
	return all, nil
}

// chAccess is the part of precondition 12 that the image and the migrations do not say. The window shares ClickHouse's data volume
// whole, the access entities that SQL made are kept in it, and `migrate-analytics` replaces only the ones access.sql names. An extra
// permissive row policy would be joined to tenant_only with OR in the release layout too. The verb prints kind and name of each entity
// that is not one of access.sql's, so every line refuses.
func (c *adoptRun) chAccess() {
	out, err := c.script("ch-access")
	if err != nil {
		c.r.refuse(AdoptCHForeign, "the row policies, quotas, users and roles that ClickHouse keeps in its data were not read")
		return
	}
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimRight(line, "\r"); line != "" {
			c.r.refuse(AdoptCHForeign, "ClickHouse keeps "+line+", which access.sql does not make; look what it is and drop it")
		}
	}
}

// databaseForeign is the part of precondition 13 that the rehearsal can not see. The window copies the whole data directory and the
// rehearsal compares a dump of the database ctrlz and the roles, so what `ALTER SYSTEM` wrote and any other database would come into
// the release layout unseen: such a setting overrides the release's own configuration, and it may log statements or load a library.
// Names alone are read, never a value.
func (c *adoptRun) databaseForeign() {
	out, err := c.script("db-foreign")
	if err != nil {
		c.r.refuse(AdoptDBForeign, "the settings of postgresql.auto.conf and the list of databases were not read")
		return
	}
	for _, line := range strings.Split(out, "\n") {
		kind, name, ok := strings.Cut(strings.TrimRight(line, "\r"), "|")
		switch {
		case !ok && kind == "":
		case ok && kind == "setting":
			c.r.refuse(AdoptDBForeign, "postgresql.auto.conf sets "+name+"; remove it with `ALTER SYSTEM RESET` and reload the database")
		case ok && kind == "database":
			c.r.refuse(AdoptDBForeign, "the database "+name+" is not one of a panel; look what it is, keep what is wanted and drop it")
		default:
			c.r.refuse(AdoptDBForeign, "the list of the settings and databases was not understood")
		}
	}
}

// hold prints how the update hold of D109 stands. It is no refusal: `adopt` keeps what it finds, and whether the live schema differs from
// the release's in any other way is the rehearsal's to say.
func (c *adoptRun) hold() {
	out, err := c.script("db-hold")
	f := strings.Split(strings.TrimSpace(out), "|")
	if err != nil || len(f) != 3 {
		c.r.note("the update hold (D109) was not read")
		return
	}
	for i, what := range []string{"INSERT on bundle_requests", "INSERT on bundle_uploads", "UPDATE on update_status"} {
		word := "taken from ctrlz_admin (held)"
		if f[i] == "t" {
			word = "held by ctrlz_admin (no hold)"
		}
		c.r.note("update hold (D109): " + what + " is " + word)
	}
	if st, err := os.Lstat(filepath.Join(c.p.Srv, "inbox")); err == nil {
		c.r.note(fmt.Sprintf("update hold (D109): %s has mode %o", filepath.Join(c.p.Srv, "inbox"), st.Mode().Perm()))
	}
}

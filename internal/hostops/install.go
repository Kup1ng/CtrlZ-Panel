package hostops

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
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// Exit codes of `install` that are not a refusal of hostcheck.
const (
	InstallOK       = 0
	InstallFailed   = 1
	InstallUsage    = 2  // the command line is wrong; nothing was read or changed
	InstallNoNode   = 36 // step 6 ended with no staged or active node bundle (`no_node_bundle`)
	InstallNotBuilt = 3
)

// InstallConfig is the command line of `install` (p6-ops 9.3).
type InstallConfig struct {
	Archive   string
	RootFile  string // default ./root.json
	RootHash  string // sha256 of root.json, hex
	HubHosts  []string
	PanelHost string
	AdminHost string
	Profile   string // mini, small, standard or "" (chosen from the memory: hostcheck.ChooseProfile)
	NTP       []string
	CheckOnly bool
	Restore   bool
	// AdminUsername is the first admin's username (`--admin-username`, p7-admin-ops 10.10.1). Every install that reaches step 7 needs it, and the
	// host tool has judged it with adminname.Valid before the lock; step 7 passes it as one argument word to admin-otp. It is not a secret,
	// and the texts of step 7 write the word NAME and never the name, because install output is often pasted into a ticket.
	AdminUsername string
}

// InstallPaths are the places an install writes. A test gives a scratch tree.
type InstallPaths struct {
	Opt        string // /opt/ctrlz
	Etc        string // /etc/ctrlz
	Srv        string // /srv/ctrlz
	Chrony     string // /etc/chrony
	DockerEtc  string // /etc/docker
	Netplan    string // /etc/netplan/90-ctrlz.yaml
	EtcGroup   string // /etc/group
	Secrets    string // /srv/ctrlz/secrets
	Trust      string // /etc/ctrlz/trust
	HostTool   HostPaths
	Firewall   Paths
	RootSymlnk string // /etc/ctrlz/root.json
	// Run is /run and AdminOTP is /run/ctrlz/admin-otp: the places of the script's run directories and of the password files of
	// `ctrlz admin reset-*`. They are paths here, and not constants of adminotp.go, so a test never lists or removes anything in the
	// real /run. Empty means no sweep and no row (AV3-6).
	Run      string
	AdminOTP string
}

// DefaultInstallPaths are the real places.
func DefaultInstallPaths() InstallPaths {
	return InstallPaths{
		Opt: "/opt/ctrlz", Etc: "/etc/ctrlz", Srv: "/srv/ctrlz", Chrony: "/etc/chrony", DockerEtc: "/etc/docker", Netplan: NetplanPath,
		EtcGroup: "/etc/group", Secrets: "/srv/ctrlz/secrets", Trust: "/etc/ctrlz/trust", HostTool: DefaultHostPaths(), Firewall: DefaultPaths(),
		RootSymlnk: "/etc/ctrlz/root.json", Run: "/run", AdminOTP: "/run/ctrlz/admin-otp",
	}
}

// Composer runs a verb of scripts/host-compose.sh (internal/hostexec.Compose).
type Composer interface {
	Do(ctx context.Context, verb string, args ...string) ([]byte, error)
}

// BundleRow is a row of `ctrlz-admin bundles --json` as step 6 reads it.
type BundleRow struct {
	Kind      string `json:"kind"`
	Version   int64  `json:"version"`
	State     string `json:"state"`
	ErrorCode string `json:"error_code"`
	// CreatedAt tells an old row of the same kind and version (a failed earlier import) from the one a new import made.
	CreatedAt time.Time `json:"created_at"`
}

// rowKey is what step 6 compares to see that a row is the one it waits for and not a failed row that was there before the import.
type rowKey struct {
	created   time.Time
	state, ec string
}

func keyOf(r BundleRow) rowKey { return rowKey{r.CreatedAt, r.State, r.ErrorCode} }

// InstallEnv is what an install reads from outside, replaced in tests.
type InstallEnv struct {
	Run     Runner
	Compose Composer
	Out     io.Writer
	Now     func() time.Time
	// Facts reads the host for the refusals; ReadInstallFacts in the real run.
	Facts func(ctx context.Context) (hostcheck.InstallFacts, error)
	// Net reads the live network for the host file; Neighbours gives the MAC of each IPv6 neighbour of an interface.
	Net        func(ctx context.Context) (NetState, error)
	Neighbours func(ctx context.Context, iface string) (map[netip.Addr]string, error)
	// Interfaces and the firewall seams of ApplyFirewall, for the one run before Docker starts.
	Interfaces func() ([]string, error)
	Acquire    func(ctx context.Context, path, command string, wait time.Duration) (func(), error)
	// MemKiB is the host's memory, for the choice of the profile.
	MemKiB int64
	// ImportBundle is the import of 6.2 in this process, under the lock the install already holds. The real ctrlz-host fills this seam
	// with the P6IMP import; a test or a build without it leaves it nil. Nil: step 6 says so and the
	// run ends with InstallNotBuilt after the steps that do not need it.
	ImportBundle func(ctx context.Context, file string) error
	// Sleep and PollEvery make step 6's wait testable; WaitBundle is the 10 minutes of D31.
	Sleep      func(time.Duration)
	PollEvery  time.Duration
	WaitBundle time.Duration
	// SecretsPublic reads this host's policy_key and catalog_key halves; the real one derives them from the private files.
	SecretsPublic func(secretsDir string) (policy, catalog ed25519.PublicKey, err error)
	AllowLab      bool
	Paths         InstallPaths
	// Rec records the run of the install at its end (p7-admin-ops 10.9 item 7), so the release in use is known from the first day. Nil records nothing.
	Rec UpgradeRecorder
	// Umask sets the process umask and returns the old one; nil is the system call. A test gives its own.
	Umask func(mask int) int
	// Chown is os.Chown; a test that is not root gives its own.
	Chown func(path string, uid, gid int) error
	// AdminOwner gives the owner of the drop directory for its check (p7-admin-ops 10.10.2); nil is the kernel's. A test is not root and gives its own.
	AdminOwner func(fi os.FileInfo) (uid, gid int, ok bool)
}

func (e InstallEnv) say(format string, a ...any) { fmt.Fprintf(e.Out, format+"\n", a...) }

// Install is `ctrlz install` (p6-ops 9.3). It returns an exit code; a failure prints its reason and never a secret.
func Install(ctx context.Context, cfg InstallConfig, env InstallEnv) int {
	if env.Now == nil {
		env.Now = time.Now
	}
	if env.Sleep == nil {
		env.Sleep = time.Sleep
	}
	if env.PollEvery == 0 {
		env.PollEvery = 5 * time.Second
	}
	if env.WaitBundle == 0 {
		env.WaitBundle = 10 * time.Minute
	}
	if env.Chown == nil {
		env.Chown = os.Chown
	}
	// Before the host is read: "none" beside a name has no meaning, and chrony would be given a server of that name.
	if len(cfg.NTP) > 1 && slices.Contains(cfg.NTP, NTPNone) {
		env.say("install: --ntp none stands alone: give the time sources, or none")
		return InstallUsage
	}
	p := env.Paths
	facts, err := env.Facts(ctx)
	if err != nil {
		env.say("install: the host could not be read: %v", err)
		return InstallFailed
	}
	// The system comes before every file of the caller (9.3 step 1, T-365): on a host that is not Ubuntu 24.04 the answer is that, with its
	// own code, and not a complaint about a root file or keys such a host was never going to have. --check takes no lock and reaches here
	// with nothing judged before.
	if r := hostcheck.Basic(facts.Basic); r != nil {
		env.say("install: %s", r.Reason)
		return r.Code
	}
	rootFile := cfg.RootFile
	if rootFile == "" {
		rootFile = "root.json"
	}
	rootBytes, err := readCapped(rootFile, 1<<20)
	if err != nil {
		env.say("install: the root file is not readable")
		return InstallFailed
	}
	facts.Restore = cfg.Restore
	facts.Profile = cfg.Profile
	envFile := filepath.Join(p.Etc, "compose.env")
	if _, err := os.Lstat(envFile); err == nil {
		facts.ComposeEnv = true
	}
	facts.KeptProfile = keptProfile(envFile)
	sum := sha256.Sum256(rootBytes)
	facts.RootHashMismatch = !strings.EqualFold(hex.EncodeToString(sum[:]), strings.TrimSpace(cfg.RootHash))
	root, rerr := trust.DecodeRoot(rootBytes)
	if rerr != nil && !facts.RootHashMismatch {
		env.say("install: the root file is not a root")
		return InstallFailed
	}
	// A repair install must not accept a release under a root older than the one installed: a rotation (4.2) may have retired the
	// keys of the old root because they leaked, and step 2 replaces the units, scripts and host tool of a release of the same
	// version as root (O10-r1-5). FirstInstall keeps the newer root file, but the archive would already have been judged by the old one.
	if !facts.RootHashMismatch && root != nil {
		if cur, err := trust.ReadRootFile(filepath.Join(p.Trust, trust.RootFile)); err == nil && cur.Version > root.Version {
			env.say("install: the root file given is older (version %d) than the installed one (version %d): give the current root file, %s", root.Version, cur.Version, filepath.Join(p.Trust, trust.RootFile))
			return hostcheck.CodeRootHash
		}
	}
	var catalogPub ed25519.PublicKey
	if !cfg.Restore && !facts.RootHashMismatch {
		pp, cp, err := env.SecretsPublic(p.Secrets)
		switch {
		case err != nil:
			facts.GrantMissing = "policy"
			env.say("install: this host's keys are missing: run `ctrlz keys --out DIR` first")
		case !trust.GrantHas(root, signv1.Role_ROLE_POLICY, pp):
			facts.GrantMissing = "policy"
		case !trust.GrantHas(root, signv1.Role_ROLE_CATALOG, cp):
			facts.GrantMissing = "catalog"
		}
		catalogPub = cp
	}
	var man *signv1.Manifest
	if !facts.RootHashMismatch && root != nil {
		if err := trust.CheckNotLab(root, env.AllowLab); err != nil {
			facts.ArchiveError = "this root holds the keys of the lab test root"
		} else if man, err = VerifyFirstEntry(cfg.Archive, root, env.Now()); errors.Is(err, errClockBehind) {
			facts.ClockBeforeCreated = true
		} else if err != nil {
			facts.ArchiveError = err.Error()
		} else {
			facts.ClockBeforeCreated = env.Now().Unix() < man.CreatedAt
		}
	}
	// Said before the judgement, so it is seen whichever way step 1 ends.
	if facts.SSHUnread {
		env.say("install: the SSH configuration of this server could not be read, so TCP 22 is assumed to be the only SSH port. The firewall opens TCP 22 alone: if you sign in on another port, stop now and change it first")
	}
	if facts.SSHConfigUnread {
		env.say("install: sshd's configuration could not be read (`sshd -T` failed), so only what ssh.socket listens on now was checked. The firewall opens TCP 22 alone: if sshd's configuration names another port, it takes effect at the next reload or reboot; stop now and change it first")
	}
	if r := hostcheck.Install(facts); r != nil {
		env.say("install: %s", r.Reason)
		return r.Code
	}
	if cfg.CheckOnly {
		env.say("install --check: every check of step 1 passed; nothing was changed")
		return InstallOK
	}

	s := &installRun{cfg: cfg, env: env, root: root, rootBytes: rootBytes, catalogPub: catalogPub, man: man}
	return s.run(ctx)
}

type installRun struct {
	cfg        InstallConfig
	env        InstallEnv
	root       *signv1.Root
	rootBytes  []byte
	catalogPub ed25519.PublicKey
	man        *signv1.Manifest
	relDir     string // /opt/ctrlz/releases/<version>
	info       release.ReleaseInfo
}

// errFirstEntryOnly is what the writer of VerifyFirstEntry returns for the second entry: ReadArchive has then verified the first.
var errFirstEntryOnly = errors.New("first entry verified")

// errClockBehind is a manifest dated further ahead than the host's clock allows; ReadArchive judged the signature first, so the archive is genuine.
var errClockBehind = errors.New("this host's clock is behind the release")

type capture struct{ buf bytes.Buffer }

func (c *capture) Write(p []byte) (int, error) { return c.buf.Write(p) }

func (*capture) Close() error { return nil }

// VerifyFirstEntry verifies the archive's first entry (the manifest) against the root and reads nothing past it (p6-ops 9.3 step
// 1). The error text is fixed: it names the kind of failure and no byte of the file.
func VerifyFirstEntry(archive string, root *signv1.Root, now time.Time) (*signv1.Manifest, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, errors.New("the release file is not readable")
	}
	defer f.Close()
	var first *capture
	m, err := manifest.ReadArchive(f, root, signv1.Kind_KIND_PANEL, now.Unix(), func(signv1.Kind) uint64 { return 0 },
		func(name string, size uint64) (io.WriteCloser, error) {
			if name == manifest.ArchiveManifestName {
				first = &capture{}
				return first, nil
			}
			return nil, errFirstEntryOnly
		})
	if errors.Is(err, manifest.ErrFuture) {
		// A clock more than the day of FutureSlack behind the manifest is the clock refusal (29), not a failed signature (26): the
		// operator's fix is to set the time, and "the dates do not pass" sends them to the archive (O10-r1-5 of round 2).
		return nil, errClockBehind
	}
	if err != nil && !errors.Is(err, errFirstEntryOnly) {
		return nil, fmt.Errorf("%s", classify(err))
	}
	if m == nil {
		// ReadArchive returns no manifest with the sentinel; verify again with a reader that accepts every entry, but only to
		// obtain the manifest the first entry carries.
		m, err = manifestOf(first, root, now)
		if err != nil {
			return nil, err
		}
	}
	return m, nil
}

func manifestOf(c *capture, root *signv1.Root, now time.Time) (*signv1.Manifest, error) {
	if c == nil {
		return nil, errors.New("the release file has no manifest")
	}
	env := &signv1.Envelope{}
	if err := protojson.Unmarshal(c.buf.Bytes(), env); err != nil {
		return nil, errors.New("the manifest does not decode")
	}
	m, err := manifest.VerifyManifest(env, root, signv1.Kind_KIND_PANEL, now.Unix())
	if err != nil {
		return nil, errors.New("the manifest does not verify")
	}
	return m, nil
}

func classify(err error) string {
	switch {
	case errors.Is(err, manifest.ErrBadArchive):
		return "the file is not a release archive"
	case errors.Is(err, manifest.ErrKindMismatch):
		return "the file is not a panel release"
	case errors.Is(err, manifest.ErrTooLarge):
		return "the manifest is too large"
	case errors.Is(err, manifest.ErrHashMismatch):
		return "a file of the release does not match its manifest"
	case errors.Is(err, manifest.ErrArchiveOrder), errors.Is(err, manifest.ErrArchiveMissing), errors.Is(err, manifest.ErrArchiveTrailing),
		errors.Is(err, manifest.ErrNotRegular), errors.Is(err, manifest.ErrNotListed), errors.Is(err, manifest.ErrSizeMismatch), errors.Is(err, manifest.ErrBadPath):
		return "the release archive is damaged or holds a file its manifest does not list"
	}
	return "the signature, the dates or the version do not pass"
}

func readCapped(p string, limit int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errors.New("file over its limit")
	}
	return b, nil
}

// run is steps 2 to 7.
func (s *installRun) run(ctx context.Context) int {
	defer s.env.installUmask()() // the directories and files of steps 4 and 5 are read by other users too
	env, cfg := s.env, s.cfg
	steps := []struct {
		name string
		fn   func(context.Context) error
	}{
		{"step 2: the release and the trust directory", s.step2},
		{"step 3: packages", s.step3},
		{"step 4: the host (tool, units, firewall, network, Docker, secrets, directories, environment, chrony)", s.step4},
	}
	if !cfg.Restore {
		steps = append(steps, struct {
			name string
			fn   func(context.Context) error
		}{"step 5: the stack", s.step5})
	}
	for _, st := range steps {
		env.say("%s", st.name)
		if err := st.fn(ctx); err != nil {
			env.say("install: %v", err)
			return InstallFailed
		}
	}
	if cfg.Restore {
		env.say("install --restore: the host is ready for a restore (ctrlz-panel.service is left disabled); P7 brings the old keys")
		return InstallOK
	}
	env.say("step 6: the bundles of the release")
	if code := s.step6(ctx); code != InstallOK {
		return code
	}
	env.say("step 7: the first admin")
	if err := s.step7(ctx); err != nil {
		env.say("install: %v", err)
		return InstallFailed
	}
	s.recordInstall(ctx)
	return InstallOK
}

// installUmask sets the umask to 022 for the length of an install step and returns the function that puts the old one back. Step 2
// of p6-ops 9.3 unpacks "with umask 022": caddy, postgres and valkey run as other users than root and read the release's
// configuration, so a root whose umask is 027 or 077 (hardened images) would otherwise leave Caddyfile, *.conf and *.sql unreadable
// to them and the directories closed (O10-r1-11).
func (e InstallEnv) installUmask() (restore func()) {
	set := e.Umask
	if set == nil {
		set = osUmask
	}
	old := set(0o022)
	return func() { set(old) }
}

// ----- step 2

// step2 unpacks the archive to /opt/ctrlz/releases/<version>/, links /opt/ctrlz/current and makes the trust directory.
func (s *installRun) step2(ctx context.Context) error {
	defer s.env.installUmask()() // step 2 of 9.3 unpacks with umask 022, whatever root's is
	p := s.env.Paths
	// Before anything is unpacked below them: the parents of a release are as much what root runs as the release is.
	for _, dir := range []string{p.Opt, filepath.Join(p.Opt, "releases")} {
		if err := ownDir(dir); err != nil {
			return err
		}
	}
	tmp, err := os.MkdirTemp(filepath.Join(p.Opt, "releases"), ".unpack-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	m, err := s.unpack(tmp)
	if err != nil {
		return err
	}
	info, err := readReleaseInfo(filepath.Join(tmp, "release.json"))
	if err != nil {
		return err
	}
	s.info = info
	s.relDir = filepath.Join(p.Opt, "releases", info.Release)
	cur := filepath.Join(p.Opt, "current")
	installed, err := currentVersion(p.Opt)
	if err != nil {
		installed = "" // a `current` that is not a link names no release; setLink below replaces it
	}
	if installed != "" && installed != info.Release {
		return fmt.Errorf("this host runs release %s; installing release %s over it is `ctrlz upgrade`, which is P7's", installed, info.Release)
	}
	if err := s.checkRepairGuards(m, info.Release); err != nil {
		return err
	}
	if err := s.placeRelease(tmp, installed == info.Release); err != nil {
		return err
	}
	if err := setLink(cur, s.relDir); err != nil {
		return err
	}
	if err := os.MkdirAll(p.Trust, 0o755); err != nil {
		return err
	}
	if err := trust.FirstInstall(p.Trust, s.rootBytes, s.catalogPub, trust.Versions{Panel: info.Release, Node: info.NodeVersion, MinVersion: minVersionOf(m)}, s.cfg.Restore, s.env.AllowLab); err != nil {
		return err
	}
	if err := setLink(p.RootSymlnk, filepath.Join(p.Trust, trust.RootFile)); err != nil {
		return err
	}
	return nil
}

// placeRelease puts the unpacked copy tmp at the release directory. Where that directory is there already it stays, with every file of it
// that is right (releasesync.go): the containers of a panel that runs bind it. installed says `current` names this release, so containers
// may exist; what they bind and is about to be replaced is recorded first, and step 5 makes those services again.
func (s *installRun) placeRelease(tmp string, installed bool) error {
	state := s.env.Paths.HostTool.StateDir
	// MkdirTemp made the copy 0700; a release directory is 0755, as `ctrlz upgrade` makes it (C3-SEC-2).
	if err := os.Chmod(tmp, 0o755); err != nil {
		return err
	}
	fi, err := os.Lstat(s.relDir)
	switch {
	case err == nil && fi.IsDir():
		// The directory itself, which planTree leaves out, and first: whoever else could write it could swap `scripts` or `host`, which the
		// tool runs and applies as root, for their own. It keeps its inode, so no container has to be made again.
		if err := copyAttrs(tmp, s.relDir); err != nil {
			return fmt.Errorf("setting the owner and mode of the release directory: %w", err)
		}
		if err := closeTree(tmp, s.relDir); err != nil {
			return fmt.Errorf("setting the owner and mode of the directories of the release: %w", err)
		}
		changes, err := planTree(tmp, s.relDir)
		if err != nil {
			return fmt.Errorf("comparing the release directory with the release file: %w", err)
		}
		if owed := servicesToRemount(changes); installed && len(owed) > 0 {
			s.env.say("install: the release directory in use differed from the release file in what %s bind; step 5 makes those containers again", strings.Join(owed, ", "))
			if err := oweRemount(state, owed); err != nil {
				return fmt.Errorf("recording the services to make again: %w", err)
			}
		}
		return applyTree(tmp, s.relDir, changes)
	case err != nil && !errors.Is(err, os.ErrNotExist):
		return err
	}
	// No directory to keep. When `current` names this release and its directory is gone, every container that bound it holds a removed one.
	if installed {
		if err := oweRemount(state, releaseMountServices()); err != nil {
			return fmt.Errorf("recording the services to make again: %w", err)
		}
	}
	if err == nil {
		if err := os.RemoveAll(s.relDir); err != nil {
			return err
		}
	}
	return os.Rename(tmp, s.relDir)
}

// checkRepairGuards holds an install over a release directory to the two rules an upgrade holds a file to (C3-SEC-W22R2-5). The unpack of
// an install passes no highest version, since it has no release in use, so an older signed file of the name in use would otherwise replace
// the kept build and bring back the defect a later build fixed: a file below the build kept under that name is refused with the word of
// the upgrade (older_build), and a file below the highest min_version versions.json holds is refused, because the host would then run a build
// under the signed floor and every later rollback and restore would be judged against a floor the running release does not meet. A kept build
// that does not read (the damaged directory a repair is for) and a host with no versions.json (a first install) judge nothing.
func (s *installRun) checkRepairGuards(m *signv1.Manifest, name string) error {
	if m == nil {
		return nil
	}
	p := s.env.Paths
	if kept, err := (ReleaseTree{Opt: p.Opt, Trust: p.Trust}).Read(name); err == nil && m.Version < kept.Manifest.Version {
		return fmt.Errorf("%w (older_build): this file is an older build of release %s, which is kept in a newer build", ErrReleaseOlderBuild, name)
	}
	if v, err := trust.ReadVersions(p.Trust); err == nil && m.Version < v.MinVersion {
		return fmt.Errorf("%w: this file's manifest version is under the min_version this host has put in use (below_min_version)", manifest.ErrBelowMinVersion)
	}
	return nil
}

// minVersionOf is the min_version the release being installed signed, or 0 when there is no manifest to read. It seeds the high-water mark of
// versions.json, which FirstInstall keeps above whatever an earlier install or upgrade already wrote (C3-SEC-W22-4).
func minVersionOf(m *signv1.Manifest) uint64 {
	if m == nil {
		return 0
	}
	return m.MinVersion
}

func readReleaseInfo(p string) (release.ReleaseInfo, error) {
	b, err := readCapped(p, 64<<10)
	if err != nil {
		return release.ReleaseInfo{}, errors.New("the release has no release.json")
	}
	var ri release.ReleaseInfo
	if err := json.Unmarshal(b, &ri); err != nil {
		return release.ReleaseInfo{}, errors.New("release.json does not decode")
	}
	if ri.Release == "" || ri.Release != filepath.Base(ri.Release) || strings.ContainsAny(ri.Release, " /\\") || strings.HasPrefix(ri.Release, ".") {
		return release.ReleaseInfo{}, errors.New("release.json does not name a usable release version")
	}
	return ri, nil
}

func currentVersion(opt string) (string, error) {
	t, err := os.Readlink(filepath.Join(opt, "current"))
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return filepath.Base(t), nil
}

// setLink points link at target, replacing a link atomically (a new link under a temporary name, then a rename over it).
func setLink(link, target string) error {
	if err := os.MkdirAll(filepath.Dir(link), 0o755); err != nil {
		return err
	}
	tmp := link + ".new"
	_ = os.Remove(tmp)
	if err := os.Symlink(target, tmp); err != nil {
		return err
	}
	return os.Rename(tmp, link)
}

// unpack reads the whole archive into dir with ReadArchive, as the same root verifies it.
func (s *installRun) unpack(dir string) (*signv1.Manifest, error) {
	return unpackArchive(s.cfg.Archive, s.root, s.env.Now().Unix(), func(signv1.Kind) uint64 { return 0 }, dir)
}

// unpackArchive is the one reader of a release file (install and `ctrlz upgrade` both come here). Files go through an os.Root of dir,
// so a name that tried to leave it fails, and each is written 0644 (the tool and the scripts are run as `sh script` or copied with a
// mode of their own). highest is the manifest version in use for an upgrade and 0 for an install, which has none.
func unpackArchive(archive string, root *signv1.Root, now int64, highest func(signv1.Kind) uint64, dir string) (*signv1.Manifest, error) {
	f, err := os.Open(archive)
	if err != nil {
		return nil, errors.New("the release file is not readable")
	}
	defer f.Close()
	return unpackReader(f, root, now, highest, dir)
}

// unpackReader is unpackArchive over a reader the caller opened. Every directory is set to 0755 and every file to 0644 after it is
// made, so the tree does not depend on the umask of the root that runs the command: postgres, valkey and caddy read these files as other
// users, and a hardened host with umask 027 would leave them unreadable (C3-SEC-2).
func unpackReader(src io.Reader, root *signv1.Root, now int64, highest func(signv1.Kind) uint64, dir string) (*signv1.Manifest, error) {
	r, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	opened := map[string]bool{}
	m, err := manifest.ReadArchive(src, root, signv1.Kind_KIND_PANEL, now, highest,
		func(name string, size uint64) (io.WriteCloser, error) {
			if !fs.ValidPath(name) || name == "." || strings.HasPrefix(name, "/") {
				return nil, errors.New("an entry name is not a relative path")
			}
			if d := path.Dir(name); d != "." {
				if err := r.MkdirAll(d, 0o755); err != nil {
					return nil, err
				}
				for p := d; p != "." && !opened[p]; p = path.Dir(p) {
					if err := r.Chmod(p, 0o755); err != nil {
						return nil, err
					}
					opened[p] = true
				}
			}
			f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
			if err != nil {
				return nil, err
			}
			if err := f.Chmod(0o644); err != nil {
				f.Close()
				return nil, err
			}
			return f, nil
		})
	if err != nil {
		return nil, fmt.Errorf("the release file did not unpack: %s", classify(err))
	}
	return m, nil
}

// ----- step 3

func (s *installRun) step3(ctx context.Context) error {
	p := s.env.Paths
	debs := filepath.Join(p.Opt, "current", "debs")
	if _, err := s.env.Compose.Do(ctx, "debs", debs); err != nil {
		return fmt.Errorf("the packages did not install: %v", err)
	}
	if err := mkdirWrite(filepath.Join(p.DockerEtc, "daemon.json"), DaemonJSON(), 0o644); err != nil {
		return fmt.Errorf("writing daemon.json: %w", err)
	}
	return nil
}

// ----- step 4

func (s *installRun) step4(ctx context.Context) error {
	env, p := s.env, s.env.Paths
	hostDir := filepath.Join(p.Opt, "current", "host")
	if err := ApplyHost(ctx, ApplyHostInput{HostDir: hostDir, Paths: p.HostTool, Run: env.Run, Panel: !s.cfg.Restore}); err != nil {
		return fmt.Errorf("the host files: %w", err)
	}
	host, err := s.hostFile(ctx)
	if err != nil {
		return err
	}
	if err := s.applyNetplan(ctx, host); err != nil {
		return err
	}
	if _, err := env.Run.Run(ctx, "systemctl", "mask", "nftables.service"); err != nil {
		return errors.New("nftables.service was not masked")
	}
	// The firewall loads before Docker starts; Docker's drop-in runs the same command again as its ExecStartPre.
	fw := FirewallEnv{Paths: p.Firewall, Run: env.Run, Now: env.Now, Interfaces: env.Interfaces, Acquire: env.Acquire, Lab: env.AllowLab}
	if code := ApplyFirewall(ctx, fw); code != FirewallOK {
		return errors.New("the firewall file did not load; Docker was not started")
	}
	if _, err := env.Run.Run(ctx, "systemctl", "enable", "--now", "docker.service"); err != nil {
		return errors.New("Docker did not start")
	}
	if err := s.loadImages(ctx); err != nil {
		return err
	}
	if s.cfg.Restore {
		return s.dirsAndEnv(ctx, host)
	}
	if _, err := env.Compose.Do(ctx, "gen-secrets", s.info.Release); err != nil {
		return errors.New("scripts/gen-secrets.sh failed")
	}
	return s.dirsAndEnv(ctx, host)
}

// applyNetplan writes the override of the host file and applies it. An override that netplan refuses must not stay in /etc/netplan:
// the next run would find the file equal to its render, skip the apply and go on, and the next boot would run netplan generate on
// the refused file and could bring up no network at all (O10-r1-2, O10-r1-10). So on a refusal the previous file comes back (or the
// new one is removed when there was none), netplan applies that state again, and the run stops with the cause.
func (s *installRun) applyNetplan(ctx context.Context, host HostFile) error {
	env, p := s.env, s.env.Paths
	if RenderNetplan(host, nil) == "" {
		return nil
	}
	carries, err := netplanDefs(ctx, env.Run)
	if err != nil {
		return fmt.Errorf("the netplan override was not written, since which definition carries each interface is not known: %w", err)
	}
	if err := netplanBlocked(host, carries); err != nil {
		return err
	}
	np := RenderNetplan(host, carries)
	// What the override leaves alone is neither a reason to refuse nor changed by it; the look after the apply watches it all the same.
	held := overridden(host, carries)
	readNet, sleep := env.Net, env.Sleep
	if readNet == nil {
		readNet = func(ctx context.Context) (NetState, error) { return ReadNet(ctx, env.Run) }
	}
	if sleep == nil {
		sleep = time.Sleep
	}
	prev, rerr := os.ReadFile(p.Netplan)
	had := rerr == nil
	marker := filepath.Join(p.HostTool.StateDir, netplanAppliedFile)
	// prev is a state to go back to only when netplan accepted it: after a run killed between the write and the apply the file on
	// disk is an unapplied render, and writing those bytes back would repeat the refusal (O10-r2-3).
	prevApplied := had && appliedMarker(marker) == sha(prev)
	if prevApplied && string(prev) == np {
		return nil
	}
	// A file equal to the render is not proof that netplan applied it: a run killed between the write and the apply leaves exactly
	// that, and the override would then only be generated at the next boot, where a refusal means no network (O10-r1-6 of round 2).
	// The marker is written after a successful apply and holds the hash of what was applied.
	ns, err := readNet(ctx)
	if err != nil {
		return errors.New("the live network was not read")
	}
	if prevApplied {
		ns = released(held, ns, prev)
	}
	if err := takenAway(held, ns); err != nil {
		return err
	}
	before := reachedBy(host, ns)
	_ = os.Remove(marker)
	if err := mkdirWrite(p.Netplan, []byte(np), 0o600); err != nil {
		return fmt.Errorf("writing the netplan override: %w", err)
	}
	// back says how the way back ended, in words that claim no more than was seen.
	back := func() string {
		ctx := context.WithoutCancel(ctx) // an operator whose terminal hangs presses Ctrl-C; the way back is taken all the same
		if prevApplied {
			_ = mkdirWrite(p.Netplan, prev, 0o600)
			_ = WriteAtomic(p.HostTool.StateDir, netplanAppliedFile, []byte(sha(prev)), 0o644, nil) // the marker was removed above
		} else {
			_ = os.Remove(p.Netplan)
		}
		if _, err := env.Run.Run(ctx, "netplan", "apply"); err != nil { // the last accepted state
			return "it was taken away again, but `netplan apply` failed on the state before it: look at the network from the server's console"
		}
		if err := stillReached(ctx, host, before, readNet, sleep); err != nil {
			return fmt.Sprintf("it was taken away again, but the network did not come back as it was (not seen: %v): look at it from the server's console", err)
		}
		return "it was taken away again and the network is as it was before it"
	}
	if _, err := env.Run.Run(ctx, "netplan", "apply"); err != nil {
		return fmt.Errorf("netplan apply failed: netplan refused the override; %s; check the interface names and the static4 lines of /etc/ctrlz/firewall.conf", back())
	}
	// netplan accepting the file is not the network standing: an operator who came in over it would be cut off, with no way back in.
	if err := stillReached(ctx, host, before, readNet, sleep); err != nil {
		return fmt.Errorf("netplan took the override and the host then lost %w; %s; look at the definitions in /etc/netplan and the lines of /etc/ctrlz/firewall.conf, and run `ctrlz install` again", err, back())
	}
	if err := os.MkdirAll(p.HostTool.StateDir, 0o755); err != nil {
		return fmt.Errorf("the netplan marker: %w", err)
	}
	if err := WriteAtomic(p.HostTool.StateDir, netplanAppliedFile, []byte(sha([]byte(np))), 0o644, nil); err != nil {
		return fmt.Errorf("the netplan marker: %w", err)
	}
	return nil
}

// netplanAppliedFile holds the sha256 of the override netplan last accepted.
const netplanAppliedFile = "netplan-applied"

func appliedMarker(path string) string {
	b, err := readCapped(path, 256)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// hostFile reads /etc/ctrlz/firewall.conf, or writes it from the host as it is now (an existing file stays: only an operator changes it).
func (s *installRun) hostFile(ctx context.Context) (HostFile, error) {
	env, p := s.env, s.env.Paths
	if b, err := os.ReadFile(p.Firewall.HostFile); err == nil {
		h, fails := ParseHostFile(string(b))
		for _, f := range fails {
			env.say("install: %s", f)
		}
		return h, nil
	}
	ns, err := env.Net(ctx)
	if err != nil {
		return HostFile{}, errors.New("the live network was not read")
	}
	var pairs []LinkPair
	var resolvers []netip.Addr
	if b, err := os.ReadFile(p.Firewall.ResolvConf); err == nil {
		resolvers = ParseResolvConf(string(b))
	}
	for _, r := range ns.Routes6 {
		if r.Default && r.Protocol == "ra" && r.Via.IsValid() {
			if macs, err := env.Neighbours(ctx, r.Dev); err == nil {
				if mac, ok := macs[r.Via]; ok {
					pairs = append(pairs, LinkPair{Addr: r.Via, MAC: mac})
				}
			}
		}
	}
	// dhcp6: the DHCPv6 server of the lease is not read here (no source on this host gives it before a real run, O18): an operator who
	// finds the host on DHCPv6 adds the line and runs install again.
	h := CaptureHostFile(ns, resolvers, pairs, nil)
	if err := mkdirWrite(p.Firewall.HostFile, []byte(FormatHostFile(h)), 0o644); err != nil {
		return HostFile{}, fmt.Errorf("writing the host file: %w", err)
	}
	env.say("the host file %s was written from the host as it is: read it, and run `ctrlz install` again after a change", p.Firewall.HostFile)
	return h, nil
}

// loadImages loads each archive of images/ and refuses a tag that is already on the host with another image id.
func (s *installRun) loadImages(ctx context.Context) error {
	return loadImageDir(ctx, s.env.Compose, filepath.Join(s.env.Paths.Opt, "current", "images"), false)
}

// loadImageDir loads each archive of a release's images/ with `docker load`. A tag already on the host with an id the archive does
// not have is refused, so a loaded archive never replaces another image under a tag (p6-ops 9.2). skipHeld leaves out an archive whose
// every tag is already held with an id of it: a restore or a rollback repeats this and loads only what is missing.
func loadImageDir(ctx context.Context, c Composer, dir string, skipHeld bool) error {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("the release has no images/")
	}
	for _, e := range ents {
		if !strings.HasSuffix(e.Name(), ".tar") || !e.Type().IsRegular() {
			continue
		}
		tar := filepath.Join(dir, e.Name())
		tags, ids, err := ImageIdentity(tar)
		if err != nil {
			return fmt.Errorf("the image archive %s is not readable", e.Name())
		}
		held := 0
		for _, tag := range tags {
			out, err := c.Do(ctx, "image-id", tag)
			if err != nil {
				return errors.New("a local image could not be inspected")
			}
			have := strings.TrimPrefix(strings.TrimSpace(string(out)), "sha256:")
			if have != "" && !ids[have] {
				return fmt.Errorf("the tag %s is on this host with another image: refusing to replace it", tag)
			}
			if have != "" {
				held++
			}
		}
		if skipHeld && held == len(tags) {
			continue
		}
		if _, err := c.Do(ctx, "load", tar); err != nil {
			return fmt.Errorf("docker load of %s failed", e.Name())
		}
	}
	return nil
}

// LoadReleaseImages loads the images/ of a kept release with `docker load`, as the restore's switch and a rollback do: an archive whose tags are
// all held with its own ids is skipped, and a tag held with another id is refused. The rehearsal of a release that is not the installed one uses it
// too (p7-admin-ops 9.10, join of C1R and C3).
func LoadReleaseImages(ctx context.Context, c Composer, k KeptRelease) error {
	return loadImageDir(ctx, c, filepath.Join(k.Dir, "images"), true)
}

// dirsAndEnv makes the directories of 3.3, compose.env and chrony's configuration.
func (s *installRun) dirsAndEnv(ctx context.Context, host HostFile) error {
	env, p := s.env, s.env.Paths
	if err := s.makeDirs(); err != nil {
		return err
	}
	text, err := s.composeEnv(host)
	if err != nil {
		return err
	}
	envPath := filepath.Join(p.Etc, "compose.env")
	if cur, err := os.ReadFile(envPath); err == nil {
		// An existing file keeps what an operator wrote; only the lines the install owns are set. Its profile stays with it: step 1 has
		// refused a --profile that asks for another one.
		text = string(cur)
		lines := s.envLines(host)
		text, _ = ReplaceEnvLines(text, lines)
	}
	if err := mkdirWrite(envPath, []byte(text), 0o644); err != nil {
		return fmt.Errorf("writing compose.env: %w", err)
	}
	conf, err := os.ReadFile(filepath.Join(p.Opt, "current", "deploy", "chrony", "panel.conf"))
	if err != nil {
		return errors.New("the release has no deploy/chrony/panel.conf")
	}
	chronyFile := filepath.Join(p.Chrony, "chrony.conf")
	// The file of an earlier install is still there: step 3 keeps a changed conffile (--force-confold in host-debs.sh).
	kept, err := readTimeSources(chronyFile)
	if err != nil {
		return fmt.Errorf("chrony.conf is there and does not read, so its time sources would be lost: %w", err)
	}
	if err := mkdirWrite(chronyFile, []byte(chronyConfWith(string(conf), s.timeSources(kept))), 0o644); err != nil {
		return fmt.Errorf("writing chrony.conf: %w", err)
	}
	if _, err := env.Run.Run(ctx, "systemctl", "restart", "chrony.service"); err != nil {
		return errors.New("chrony did not start")
	}
	return nil
}

// envLines are the lines of compose.env that the install owns.
func (s *installRun) envLines(host HostFile) []string {
	p := s.env.Paths
	lines := []string{"CTRLZ_ENV_FILE=" + filepath.Join(p.Etc, "compose.env"), "CTRLZ_SECRETS_DIR=" + p.Secrets}
	if len(s.cfg.HubHosts) > 0 {
		lines = append(lines, "CTRLZ_HUB_HOST="+strings.Join(s.cfg.HubHosts, ","))
	}
	if s.cfg.PanelHost != "" {
		// CLAIM_HOST goes with the panel host (D82). Without it Compose serves the claim link on verify.localhost, which no phone or
		// router can open, and the daily certificate step finds the hosts not applied and does nothing until domain-apply runs by hand.
		lines = append(lines, "CTRLZ_PANEL_HOST="+s.cfg.PanelHost, "CLAIM_HOST="+certcheck.ClaimHost(s.cfg.PanelHost))
	}
	if s.cfg.AdminHost != "" {
		lines = append(lines, "CTRLZ_ADMIN_HOST="+s.cfg.AdminHost)
	}
	dns, _ := WorkerDNSLines(host.Resolvers)
	return append(lines, dns...)
}

// composeEnv is a new compose.env: the release's example file, the profile's file, and the lines the install owns, in the shape of
// scripts/select-profile.sh.
func (s *installRun) composeEnv(host HostFile) (string, error) {
	p := s.env.Paths
	dir := filepath.Join(p.Opt, "current", "deploy", "compose")
	example, err := os.ReadFile(filepath.Join(dir, ".env.example"))
	if err != nil {
		return "", errors.New("the release has no deploy/compose/.env.example")
	}
	// A compose.env that is there keeps its own profile (dirsAndEnv keeps the file, and the text built here is not used). A new one
	// takes the profile the memory allows, or a smaller one that --profile names; step 1 has refused the rest already.
	profile := keptProfile(filepath.Join(p.Etc, "compose.env"))
	if profile == "" {
		var refusal *hostcheck.Refusal
		if profile, refusal = hostcheck.ChooseProfile(s.cfg.Profile, s.env.MemKiB); refusal != nil {
			return "", refusal
		}
	}
	pf, err := os.ReadFile(filepath.Join(dir, "profiles", profile+".env"))
	if err != nil {
		return "", fmt.Errorf("the release has no profile %s", profile)
	}
	text := string(example) + "\n# --- profile: " + profile + " (profiles/" + profile + ".env) ---\n" + string(pf)
	text, _ = ReplaceEnvLines(text, s.envLines(host))
	return text, nil
}

// chronyConfHeader marks the file as the install's; the firewall run reads it (applyRun.chronyIsOurs).
const chronyConfHeader = "# Written by `ctrlz install` from deploy/chrony/panel.conf (p6-ops 9.3 step 4). Do not edit.\n"

// ChronyConf is /etc/chrony/chrony.conf from deploy/chrony/panel.conf: the --ntp sources as `server ... iburst` lines, or none
// (a panel with no route out serves its own time at stratum 10, `local stratum 10 orphan`, which panel.conf holds).
func ChronyConf(panelConf string, ntp []string) string {
	servers := make([]string, 0, len(ntp))
	for _, n := range ntp {
		servers = append(servers, n+" iburst")
	}
	return chronyConfWith(panelConf, servers)
}

// chronyConfWith is ChronyConf with each source as the words that follow `server`.
func chronyConfWith(panelConf string, servers []string) string {
	var b strings.Builder
	b.WriteString(chronyConfHeader)
	b.WriteString(strings.TrimRight(panelConf, "\n"))
	b.WriteString("\n")
	for _, s := range servers {
		b.WriteString("server " + s + "\n")
	}
	return b.String()
}

// NTPNone is the value of --ntp that removes the time sources an earlier install wrote. Without the flag they are kept.
const NTPNone = "none"

// readTimeSources returns what follows `server` on each such line of the file at path, when `install` or `adopt` wrote that file. A
// file of the distribution or of an operator is not ours to carry, and no file means nothing to keep.
func readTimeSources(path string) ([]string, error) {
	b, err := readCapped(path, 1<<20)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if !strings.HasPrefix(string(b), chronyConfHeader) {
		return nil, nil
	}
	var out []string
	for _, line := range strings.Split(string(b), "\n") {
		if f := strings.Fields(line); len(f) >= 2 && f[0] == "server" {
			if s := strings.Join(f[1:], " "); !slices.Contains(out, s) {
				out = append(out, s)
			}
		}
	}
	return out, nil
}

// timeSources chooses the `server` lines of this run and says which way it chose. A repeat install without --ntp is a repair, and a panel
// that lost its upstream time by one drifts until TOTP codes and time rules fail on it and on every node.
func (s *installRun) timeSources(kept []string) []string {
	names := func(lines []string) string {
		var out []string
		for _, l := range lines {
			out = append(out, strings.Fields(l)[0])
		}
		return strings.Join(out, ", ")
	}
	switch {
	case len(s.cfg.NTP) == 1 && s.cfg.NTP[0] == NTPNone:
		if len(kept) > 0 {
			s.env.say("install: --ntp none: the time sources %s are removed; this server serves its own clock", names(kept))
		}
		return nil
	case len(s.cfg.NTP) > 0:
		servers := make([]string, 0, len(s.cfg.NTP))
		for _, n := range s.cfg.NTP {
			servers = append(servers, n+" iburst")
		}
		return servers
	}
	if len(kept) > 0 {
		s.env.say("install: the time sources of the earlier install are kept: %s (--ntp a,b replaces them, --ntp none removes them)", names(kept))
	}
	return kept
}

// makeDirs makes the directories of 3.3 with their owners: 65532 for what the services write, root for the rest.
// dirSpec is a directory of 3.3 with the owner and mode 9.4 expects. `doctor` reads the same list, so what install makes and what doctor
// checks cannot drift apart.
type dirSpec struct {
	path string
	mode os.FileMode
	uid  int
}

// serviceUID is the user every Go service runs as.
const serviceUID = 65532

// inboxMode is the mode of the inbox (3.3): the worker's own and nobody else's. It is named because `bundle import` asks for it too.
const inboxMode os.FileMode = 0o700

func dirSpecs(p InstallPaths) []dirSpec {
	return []dirSpec{
		{filepath.Join(p.Srv, "bundles"), 0o755, serviceUID}, {filepath.Join(p.Srv, "catalog"), 0o755, serviceUID}, {filepath.Join(p.Srv, "geoip"), 0o755, serviceUID},
		{filepath.Join(p.Srv, "inbox"), inboxMode, serviceUID}, {filepath.Join(p.Srv, "hostfw"), 0o750, serviceUID},
		{p.Secrets, 0o700, 0}, {p.HostTool.StateDir, 0o755, 0}, {p.Etc, 0o755, 0},
	}
}

func (s *installRun) makeDirs() error {
	p := s.env.Paths
	for _, x := range dirSpecs(p) {
		if err := os.MkdirAll(x.path, x.mode); err != nil {
			return err
		}
		if err := os.Chmod(x.path, x.mode); err != nil {
			return err
		}
		if err := s.env.Chown(x.path, x.uid, x.uid); err != nil {
			return fmt.Errorf("owner of %s: %w", x.path, err)
		}
	}
	// The NTS directory of chrony: written by the hub (65532), read by chrony through its group; the setgid bit gives new files the
	// directory's group, and nothing here runs setfacl as root on a path the hub can replace with a link.
	nts := filepath.Join(p.Chrony, "ctrlz-nts")
	if err := os.MkdirAll(nts, 0o750); err != nil {
		return err
	}
	gid, err := groupID(p.EtcGroup, "_chrony")
	if err != nil {
		return err
	}
	if err := s.env.Chown(nts, serviceUID, gid); err != nil {
		return err
	}
	return os.Chmod(nts, os.ModeSetgid|0o750)
}

func groupID(file, name string) (int, error) {
	b, err := readCapped(file, 1<<20)
	if err != nil {
		return 0, err
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 3 && f[0] == name {
			var n int
			if _, err := fmt.Sscanf(f[2], "%d", &n); err == nil {
				return n, nil
			}
		}
	}
	return 0, fmt.Errorf("the group %s does not exist (chrony is not installed?)", name)
}

// ----- step 5

func (s *installRun) step5(ctx context.Context) error {
	state := s.env.Paths.HostTool.StateDir
	if err := s.remount(ctx, readRemountOwed(state)); err != nil {
		return err
	}
	if _, err := s.env.Compose.Do(ctx, "up", "300"); err != nil {
		return errors.New("the stack did not become healthy within 300 s")
	}
	// Only now is the debt paid: a run that ends before this makes the containers again the next time.
	if err := os.Remove(filepath.Join(state, remountOwedFile)); err != nil && !errors.Is(err, os.ErrNotExist) {
		s.env.say("install: %s could not be removed; the next install makes those containers once more", filepath.Join(state, remountOwedFile))
	}
	s.chronyTakesTheLeaf(ctx)
	return nil
}

// remount makes the containers of the named services again, so that they bind the files that are there now. A script of a build before
// the verb answers 2; stopping the stack does the same for every service, since a container binds its sources at each start.
func (s *installRun) remount(ctx context.Context, services []string) error {
	if len(services) == 0 {
		return nil
	}
	_, err := s.env.Compose.Do(ctx, "remount", services...)
	if ExitCode(err) == scriptUnknownVerb {
		_, err = s.env.Compose.Do(ctx, "stop")
	}
	if err != nil {
		return fmt.Errorf("the containers of %s were not made again", strings.Join(services, ", "))
	}
	return nil
}

// ntsLeafWait is how long the install waits for the hub's first NTS leaf, which the hub writes in its first pass after its start.
const ntsLeafWait = 2 * time.Minute

// chronyTakesTheLeaf restarts chrony once the hub has written its NTS leaf (P4 7.10). Step 4 started chrony before any leaf
// existed and chrony reads it only at start, so without this every new panel served no NTS to its nodes and held the alert
// nts_leaf_written until somebody restarted chrony by hand. The mark tells the hub that the restart happened, as the drop-in
// deploy/chrony/ctrlz-nts-started.conf would, and the hub ends the alert. Nothing here fails the install.
func (s *installRun) chronyTakesTheLeaf(ctx context.Context) {
	env, p := s.env, s.env.Paths
	nts := ntsStart{Run: env.Run, Chrony: p.Chrony, Release: filepath.Join(p.Opt, "current"), Now: env.Now, Every: env.PollEvery, Wait: ntsLeafWait,
		Sleep: func(_ context.Context, d time.Duration) error { env.Sleep(d); return nil }}
	if left := nts.restart(ctx); left != "" {
		env.say("install: %s", left)
	}
}

// touchMark makes an empty file of the time at. An earlier mark is removed and the new one created exclusively, so no link is
// ever written through.
func touchMark(path string, at time.Time) error {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	return errors.Join(f.Close(), os.Chtimes(path, at, at))
}

// ----- step 6

// bundleFile is a file of the release's bundles/ named <kind>-<version>.ctrlz.
type bundleFile struct {
	Path    string
	Kind    string
	Version int64
}

// bundleOrder is the order of 9.1: node first, because the install command of a node needs it.
func bundleOrder() []string {
	return []string{"node", "xray", "dnsroot", "geoip", "services", "filters"}
}

func listBundleFiles(dir string) ([]bundleFile, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var out []bundleFile
	for _, e := range ents {
		name := e.Name()
		if !e.Type().IsRegular() || !strings.HasSuffix(name, ".ctrlz") {
			continue
		}
		kind, ver, ok := strings.Cut(strings.TrimSuffix(name, ".ctrlz"), "-")
		if !ok {
			continue
		}
		var v int64
		if _, err := fmt.Sscanf(ver, "%d", &v); err != nil || v <= 0 {
			continue
		}
		out = append(out, bundleFile{Path: filepath.Join(dir, name), Kind: kind, Version: v})
	}
	order := bundleOrder()
	rank := func(k string) int {
		for i, o := range order {
			if o == k {
				return i
			}
		}
		return len(order)
	}
	sort.SliceStable(out, func(i, j int) bool { return rank(out[i].Kind) < rank(out[j].Kind) })
	return out, nil
}

// SkipBundle says the file is held already: a row of its kind that is not failed, at its version or above.
func SkipBundle(f bundleFile, rows []BundleRow) bool {
	for _, r := range rows {
		if r.Kind == f.Kind && r.State != "failed" && r.Version >= f.Version {
			return true
		}
	}
	return false
}

// BundleStep is the import of the release's bundles/ that install step 6 and `ctrlz upgrade` share (p6-ops 9.3 step 6, p7-admin-ops 10.9
// item 4 step 3): each file goes through the import of 6.2, and the worker is waited for at most ten minutes per file.
type BundleStep struct {
	Compose   Composer
	Import    func(ctx context.Context, file string) error
	Now       func() time.Time
	Sleep     func(time.Duration)
	PollEvery time.Duration
	Wait      time.Duration
	Say       func(format string, a ...any)
}

func (b BundleStep) rows(ctx context.Context) ([]BundleRow, error) {
	out, err := b.Compose.Do(ctx, "admin", "bundles", "--json")
	if err != nil {
		return nil, err
	}
	var rows []BundleRow
	if err := json.Unmarshal(out, &rows); err != nil {
		return nil, errors.New("ctrlz-admin bundles did not answer in JSON")
	}
	return rows, nil
}

// nodeBundleHeld says the panel holds a node bundle at exactly version, staged or active. Run ends on any staged or active node row,
// which is what an install needs (some node bundle, so that a node can enrol); an upgrade raises the nodes to one version and needs that one.
func (b BundleStep) nodeBundleHeld(ctx context.Context, version int64) bool {
	rows, err := b.rows(ctx)
	if err != nil {
		return false
	}
	for _, r := range rows {
		if r.Kind == "node" && r.Version == version && (r.State == "staged" || r.State == "active") {
			return true
		}
	}
	return false
}

// withDefaults fills the waits that the real wiring must never leave at zero: a zero Wait reads the rows once and calls a bundle that the
// worker has not taken yet "not taken", and the check that follows then judges the rows of the old bundle (C3-R1-2).
func (b BundleStep) withDefaults() BundleStep {
	if b.Wait == 0 {
		b.Wait = 10 * time.Minute
	}
	if b.PollEvery == 0 {
		b.PollEvery = 5 * time.Second
	}
	if b.Now == nil {
		b.Now = time.Now
	}
	if b.Sleep == nil {
		b.Sleep = time.Sleep
	}
	return b
}

// Run imports the files of dir in the order of 9.1; only, when it is not empty, names the kinds to take (the rest are left alone). A
// bundle that is refused or held is printed and the run goes on. Without a staged or active node row it ends with InstallNoNode.
func (b BundleStep) Run(ctx context.Context, dir string, only ...string) int {
	b = b.withDefaults()
	files, err := listBundleFiles(dir)
	if err != nil {
		b.Say("install: the release has no bundles/")
		return InstallFailed
	}
	for _, f := range files {
		if len(only) > 0 && !slices.Contains(only, f.Kind) {
			continue
		}
		rows, err := b.rows(ctx)
		if err != nil {
			b.Say("install: the bundle rows were not read: %v", err)
			return InstallFailed
		}
		if SkipBundle(f, rows) {
			b.Say("  %s %d: held already", f.Kind, f.Version)
			continue
		}
		if b.Import == nil {
			b.Say("  %s %d: the import of 6.2 is not built in this tool yet", f.Kind, f.Version)
			return InstallNotBuilt
		}
		if err := b.Import(ctx, f.Path); err != nil {
			b.Say("  %s %d: refused: %v", f.Kind, f.Version, err)
			continue
		}
		if st := b.waitRow(ctx, f, rows); st != "" {
			b.Say("  %s %d: %s", f.Kind, f.Version, st)
		}
	}
	rows, err := b.rows(ctx)
	if err != nil {
		b.Say("install: the bundle rows were not read: %v", err)
		return InstallFailed
	}
	for _, r := range rows {
		if r.Kind == "node" && (r.State == "staged" || r.State == "active") {
			return InstallOK
		}
	}
	b.Say("install: no_node_bundle: the panel has no staged or active node bundle, so no node can be enrolled")
	return InstallNoNode
}

// step6 imports each bundle of the release (p6-ops 9.3 step 6).
func (s *installRun) step6(ctx context.Context) int {
	env := s.env
	// The inbox rule of `bundle import` cannot bite here: step 4 has just made the inbox the worker's (makeDirs).
	return BundleStep{Compose: env.Compose, Import: env.ImportBundle, Now: env.Now, Sleep: env.Sleep, PollEvery: env.PollEvery, Wait: env.WaitBundle, Say: env.say}.
		Run(ctx, filepath.Join(env.Paths.Opt, "current", "bundles"))
}

// waitRow waits until the worker has taken the file (a row of its kind and version), and returns the state it reached.
// A row of its kind and version that was there before the import (a failed one, which SkipBundle lets through) and has not changed
// is not the answer: it would end the wait at once with the old failure while the worker had not looked at the new file (O10-r1-16).
func (b BundleStep) waitRow(ctx context.Context, f bundleFile, before []BundleRow) string {
	old := map[rowKey]bool{}
	for _, r := range before {
		if r.Kind == f.Kind && r.Version == f.Version {
			old[keyOf(r)] = true
		}
	}
	deadline := b.Now().Add(b.Wait)
	for {
		rows, err := b.rows(ctx)
		if err == nil {
			for _, r := range rows {
				if r.Kind == f.Kind && r.Version == f.Version && !old[keyOf(r)] {
					if r.ErrorCode != "" {
						return r.State + " (" + r.ErrorCode + ")"
					}
					return r.State
				}
			}
		}
		if ctx.Err() != nil || !b.Now().Before(deadline) {
			return "not taken by the worker within the wait"
		}
		b.Sleep(b.PollEvery)
	}
}

// ----- step 7

// AdminExistsCode is the exit code of `host-compose.sh admin-otp bootstrap` when the admin container answered "an admin already exists".
const AdminExistsCode = 10

// Exit codes of the script that mean the release's own script refused what the tool sent: 12 is an argument (the count, an OUT that
// exists, the name) and 2 is a verb it does not know. The tool and the script come from one release and the tool refuses every name the
// script would, so either one is a bug of ours (p7-admin-ops 10.10.1 item 3).
const (
	scriptRefusedArg  = 12
	scriptUnknownVerb = 2
)

func (s *installRun) step7(ctx context.Context) error {
	env, p := s.env, s.env.Paths
	out := filepath.Join(p.Etc, "bootstrap-password")
	// Under the lock install already holds: a one-off admin container or a run directory that a killed run left must not meet this one.
	env.AdminOTP().CleanRun(ctx, func(w string) { env.say("install: %s", w) })
	// A Ctrl-C, TERM or HUP during the reap: no verb has run. The text of a verb that did not end well ("the first admin may have
	// been created") would send the operator to reset the password of an admin nobody made. Nothing has been renamed yet either.
	if ctx.Err() != nil {
		return errors.New("step 7 was stopped before anything ran; no admin was created by this run; run install again")
	}
	// The verb writes a new file and refuses a path that exists. It gets a path of its own, and the file replaces an earlier
	// bootstrap-password only after the verb ended with 0: the path of that file was printed by the earlier run, and the operator may
	// not have read it yet. When the admin exists already (exit 10) no new password is made, and the old file is the only copy
	// (O10-r2-1).
	tmp := out + ".new"
	// A run that was killed between the verb and the rename leaves tmp holding the only copy of a password whose admin may exist
	// (O10-r3-1). It is put aside, never deleted: when the verb answers "an admin exists" it is that admin's password and replaces the
	// older file; when the verb makes a new admin it belongs to nobody and goes; when the verb fails it is put back.
	aside := out + ".interrupted"
	// A run killed after it put tmp aside and before it restored or promoted the file leaves aside alone: the next run takes it up
	// again, or a second kill would strand the only copy of that password with no message naming it (O10-r4-1). When both exist,
	// tmp is the newer one and replaces aside.
	haveAside := false
	if fi, err := os.Lstat(aside); err == nil {
		if fi.Mode().IsRegular() {
			haveAside = true
		} else {
			_ = os.Remove(aside)
		}
	}
	if fi, err := os.Lstat(tmp); err == nil {
		if fi.Mode().IsRegular() {
			if err := os.Rename(tmp, aside); err != nil {
				return errors.New("a password file left by an interrupted install could not be put aside: remove " + tmp + " by hand and run install again")
			}
			haveAside = true
		} else {
			_ = os.Remove(tmp)
		}
	}
	if _, err := env.Compose.Do(ctx, "admin-otp", "bootstrap", tmp, s.cfg.AdminUsername); err != nil {
		_ = os.Remove(tmp)
		code := ExitCode(err)
		// Only "an admin exists already" is no failure: a host that is installed again has its first admin. Any other end (the
		// container could not write the file, the database refused) means nobody may be able to sign in, and the install says so.
		if code != AdminExistsCode {
			if haveAside {
				// A failed restore loses nothing: the next run takes aside up again. The operator is told where the file is.
				if err := os.Rename(aside, tmp); err != nil {
					return errors.New("the first admin may exist, and the password an interrupted install left is in " + aside + ": keep it; fix the cause and run install again")
				}
			}
			if code == scriptRefusedArg || code == scriptUnknownVerb {
				return errors.New("the release's host-compose.sh refused admin-otp: this is a bug; the first admin was not created")
			}
			// Any other code, a run a signal stopped among them: the row of the admin is committed before the password file is written
			// (AUTH 10.1), so a container that died after the commit leaves an admin that exists.
			return errors.New("step 7 failed: the first admin may have been created (its row is written before the password file); run install again, and when it says the first admin exists already, run sudo ctrlz admin reset-password --user NAME")
		}
		if haveAside {
			if err := os.Rename(aside, out); err != nil {
				return errors.New("the first admin exists and an interrupted install left its password in " + aside + ", which could not be put in place: move it to " + out + " by hand")
			}
			env.say("the first admin exists already: the one-time password an interrupted install left is now in %s (root only): read it, and delete it", out)
		} else {
			env.say("the first admin exists already: the username given was not used and no password was made (sudo ctrlz admin reset-password --user NAME makes a new one)")
		}
	} else {
		if haveAside {
			_ = os.Remove(aside)
		}
		if err := os.Rename(tmp, out); err != nil {
			_ = os.Remove(tmp)
			return errors.New("the first admin was created but its password file could not be put in place: run sudo ctrlz admin reset-password --user NAME")
		}
		env.say("the first admin was created; its one-time password is in %s (root only, valid 24 hours): sign in at https://%s, change the password and enrol TOTP, then delete the file", out, orDefault(s.cfg.AdminHost))
	}
	host := s.cfg.PanelHost
	if host == "" {
		host = "(the default of compose.env)"
	}
	env.say("panel: https://%s    admin: https://%s", host, orDefault(s.cfg.AdminHost))
	env.say("kek_root is at %s: copy it to offline media and then delete it from this host (AUTH 8.3)", filepath.Join(p.Secrets, "kek_root"))
	return nil
}

func orDefault(h string) string {
	if h == "" {
		return "(the default of compose.env)"
	}
	return h
}

// recordInstall writes the one run an install records: class panel, install true, the release and its manifest version. A record that
// cannot be sent is kept by the recorder and sent with the next one, so a failure here is told and never ends the install.
func (s *installRun) recordInstall(ctx context.Context) {
	if s.env.Rec == nil {
		return
	}
	d := opsrec.UpgradeDetail{Class: "panel", To: s.info.Release, Code: s.info.Code, Install: true, Rollback: "no_previous",
		Steps: map[string]string{opsrec.StepFinish: opsrec.StepOK}, Releases: []string{s.info.Release}}
	tree := ReleaseTree{Opt: s.env.Paths.Opt}
	if k, err := tree.Read(s.info.Release); err == nil {
		d.ManifestVersion = int64(k.Manifest.Version)
	}
	// An install over a release in use is the documented repair, and the earlier releases stay kept: it says nothing about the way back, so
	// the page keeps the judgement of the run that put the release in use. "no_previous" is written only when no other release is kept
	// (C3-W22R3-1).
	if kept, err := tree.Kept(); err == nil && len(kept) > 0 {
		d.Releases = d.Releases[:0]
		for _, k := range kept {
			d.Releases = append(d.Releases, k.Name)
			if k.Name != s.info.Release {
				d.Rollback = ""
			}
		}
		if len(d.Releases) == 0 {
			d.Releases = []string{s.info.Release}
		}
	}
	now := s.env.Now()
	if err := recordUpgradeRun(ctx, s.env.Rec, newRunID(), opsrec.KindUpgrade, opsrec.StateOK, now, now, d); err != nil {
		s.env.say("install: the record of this install was not sent: %v", err)
	}
}

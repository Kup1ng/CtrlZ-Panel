package release

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/schemacompat"
)

// ReleaseInfo is release.json (p7-admin-ops 10.2). The upgrade grammar is P7's, so the builder owns only the
// shape: the fields a maintainer states come from a file, and Release, NodeVersion and Code are filled by the build,
// because they are facts about the tree and a hand-written one would drift. Code is the highest migration the release embeds
// (spec 10.5 item 6): the number that TooOldError names and that rollback and upgrade compare with schema_compat.min_code.
type ReleaseInfo struct {
	Release     string   `json:"release"`
	MinFrom     string   `json:"min_from"`
	Code        int64    `json:"code"`
	NodeVersion uint64   `json:"node_version"`
	Secrets     []string `json:"secrets"`
	KeyDomains  []string `json:"key_domains"`
	Bootstrap   bool     `json:"bootstrap"`
	MinFreeGiB  int      `json:"min_free_gib"`
}

// LoadReleaseInfo reads the maintainer's part of release.json, refusing unknown fields.
func LoadReleaseInfo(path string) (ReleaseInfo, error) {
	b, err := readCapped(path, 64<<10)
	if err != nil {
		return ReleaseInfo{}, err
	}
	var ri ReleaseInfo
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&ri); err != nil {
		return ReleaseInfo{}, errors.New("release: the release info file does not decode")
	}
	return ri, nil
}

func (ri ReleaseInfo) check() error {
	if !versionRe.MatchString(ri.Release) {
		return errors.New("release: the release version is not usable as an image tag")
	}
	// The release is ordered against min_from and against the release in use by `ctrlz upgrade`, `ctrlz rollback` and the kept-release
	// reader, all of which refuse a name that is not dotted decimal. A name like 26.12.0-rc1 would build, unpack, and then be unreadable on
	// the host, so the builder refuses it, with or without a min_from (C3-R1-5).
	if _, err := ParseVersion(ri.Release); err != nil {
		return errors.New("release: the release is a dotted decimal name (26.12.0) so that releases can be ordered")
	}
	if !ValidName(ri.Release) {
		return errors.New("release: the release is two or three numbers of up to three digits (26.12.0), the form the audit log keeps")
	}
	if ri.MinFreeGiB < 1 || ri.MinFreeGiB > 4096 {
		return errors.New("release: min_free_gib is 1 to 4096")
	}
	if ri.MinFrom != "" {
		// min_from is compared with the release in use by ctrlz upgrade (p7-admin-ops 10.9 item 3), so it must be a number a comparison can read, and
		// a release that demands a start newer than itself could be installed by nobody.
		cmp, err := CompareVersions(ri.MinFrom, ri.Release)
		if err != nil {
			return errors.New("release: min_from and the release are dotted decimal names (26.12.0) so that releases can be ordered")
		}
		if cmp > 0 {
			return errors.New("release: min_from is above the release")
		}
	}
	return nil
}

// PanelKinds are the data and code bundles the panel file carries under bundles/, in the order they are built
// (9.1): `panel` itself is last, so it can list the others.
func PanelKinds() []signv1.Kind {
	return []signv1.Kind{
		signv1.Kind_KIND_NODE, signv1.Kind_KIND_XRAY, signv1.Kind_KIND_DNSROOT,
		signv1.Kind_KIND_GEOIP, signv1.Kind_KIND_SERVICES, signv1.Kind_KIND_FILTERS,
	}
}

// RequiredUnits are the files under host/units/ (p6-ops 9.1, and the backup timers of p7-admin-ops 9.1), each by its path below
// /etc/systemd/system/. The build fails when one is missing, so a release that cannot start itself at boot, renew its certificates
// or back itself up is not made.
func RequiredUnits() []string {
	return []string{
		"ctrlz-panel.service", "ctrlz-cert-apply.service", "ctrlz-cert-apply.timer",
		"ctrlz-firewall.service", "ctrlz-firewall.timer", "ctrlz-firewall.path", "ctrlz-firewall-boot.service",
		"ctrlz-backup-wal.service", "ctrlz-backup-wal.timer", "ctrlz-backup-base.service", "ctrlz-backup-base.timer",
		"ctrlz-backup-clickhouse.service", "ctrlz-backup-clickhouse.timer", "ctrlz-backup-nightly.service", "ctrlz-backup-nightly.timer",
		"docker.service.d/ctrlz-firewall.conf",
	}
}

// RequiredDebs are the packages of the panel's debs/ (an install runs offline).
func RequiredDebs() []string {
	return []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "chrony", "nftables"}
}

// PinnedDebs are the packages of RequiredDebs that sources.yaml pins by size and SHA-256. The others (chrony,
// nftables and their closure) are gathered with apt, whose signatures it checks, as the registry says.
func PinnedDebs() []string { return RequiredDebs()[:4] }

// FeedsPanelDebs is the Feeds value that marks a registry input as one file of the panel's debs/.
const FeedsPanelDebs = "panel debs/"

// hostScripts are the scripts of scripts/ that run on the host. A host tool that names a scripts/host-*.sh must find it here: a script missing
// from the release is a verb that exits non-zero on every real server while every unit test passes against a fake runner
// (TestEveryHostScriptTheCodeNamesIsShipped keeps the two in step).
func hostScripts() []string {
	return []string{"gen-secrets.sh", "domain-apply.sh", "rotate-spool-key.sh", "host-compose.sh", "host-debs.sh", "host-backup.sh", "host-rehearsal.sh"}
}

// PanelInputs are the inputs of BuildPanel.
type PanelInputs struct {
	// Repo is the repository root.
	Repo string
	// Units is the directory whose files become host/units/ (each by its path below it).
	Units string
	// HostTool is the static ctrlz-host binary.
	HostTool string
	// Images, Debs and Bundles are the directories of the image archives, the .deb files and the signed
	// <kind>-<version>.ctrlz files of PanelKinds.
	Images, Debs, Bundles string
	// Sources is the registry (tools/release/sources.yaml): the files of debs/ are held to its pins.
	Sources *Sources
	// Notices is THIRD_PARTY_NOTICES.
	Notices string
	// Info is the maintainer's release.json.
	Info ReleaseInfo
	// RootPath is root.json: every bundle file is verified against it before it goes in.
	RootPath string
	// Out is the directory to create. Now is the clock; Highest the highest panel version known.
	Out     string
	Now     int64
	Highest uint64
	// MinVersion is the lowest panel version a rollback may reach (0 means the version itself).
	MinVersion uint64
}

// BuildPanel assembles the tree of p7-admin-ops 10.2 and writes its unsigned manifest. The owner signs it with
// two root keys, and Pack writes panel-<version>.ctrlz. Every check that can be made without a server is made
// here: the Compose set (S5), the units, the packages, and that each bundle file verifies against root.json.
func BuildPanel(o PanelInputs) (*signv1.Manifest, error) {
	if err := o.Info.check(); err != nil {
		return nil, err
	}
	if o.Sources == nil {
		return nil, errors.New("release: a panel build needs the sources registry, which holds the pins of debs/")
	}
	root, err := readRoot(o.RootPath)
	if err != nil {
		return nil, err
	}
	compose, err := readCapped(filepath.Join(o.Repo, "deploy", "compose", "docker-compose.yml"), 4<<20)
	if err != nil {
		return nil, err
	}
	plan, err := ImagePlan(compose)
	if err != nil {
		return nil, err
	}
	relYML, err := RenderReleaseYML(plan, o.Info.Release)
	if err != nil {
		return nil, err
	}
	archives, err := releaseArchives(compose, relYML, o.Images)
	if err != nil {
		return nil, err
	}
	var in []Input
	add := func(dir, prefix string, repoPart bool, keep func(rel string) bool) error {
		files, err := CollectDir(dir)
		if err != nil {
			return err
		}
		for _, f := range files {
			// A file of the working tree that git ignores must not ride into a signed release: the owner signs a
			// list of paths and cannot tell a leaf key from a template.
			if repoPart {
				if err := refuseRuntimeState(prefix + f.Path); err != nil {
					return err
				}
			}
			if keep == nil || keep(f.Path) {
				in = append(in, Input{Path: prefix + f.Path, Src: f.Src})
			}
		}
		return nil
	}
	if err := add(filepath.Join(o.Repo, "deploy"), "deploy/", true, deployFile); err != nil {
		return nil, err
	}
	for _, d := range []string{"migrations/postgres/bootstrap", "internal/ratelimit/lua", "content/fa/tech", "content/en/tech"} {
		if err := add(filepath.Join(o.Repo, filepath.FromSlash(d)), d+"/", true, nil); err != nil {
			return nil, err
		}
	}
	for _, s := range hostScripts() {
		in = append(in, Input{Path: "scripts/" + s, Src: filepath.Join(o.Repo, "scripts", s)})
	}
	// Only the archives S5 matched to the plan go in: release-images.sh never cleans its output directory, so an
	// older release's archive may lie beside them.
	for _, a := range archives {
		in = append(in, Input{Path: "images/" + a, Src: filepath.Join(o.Images, a)})
	}
	if err := addUnits(o, &in); err != nil {
		return nil, err
	}
	in = append(in, Input{Path: "host/ctrlz", Src: o.HostTool}, Input{Path: "THIRD_PARTY_NOTICES", Src: o.Notices})
	debSums, err := addDebs(o.Debs, o.Sources, &in)
	if err != nil {
		return nil, err
	}
	nodeVersion, err := addBundles(o, root, &in)
	if err != nil {
		return nil, err
	}
	info := o.Info
	info.NodeVersion = nodeVersion
	// The code is a number the tree decides. A maintainer's file may leave it out (0) or repeat the right one; any other
	// value is a release that would tell an operator, after a refused rollback, to install something that cannot run.
	code, err := migrationCode(o.Repo)
	if err != nil {
		return nil, err
	}
	if info.Code != 0 && info.Code != code {
		return nil, fmt.Errorf("release: release.json states code %d, and the migrations of this tree end at %d: leave code out and the build fills it", info.Code, code)
	}
	info.Code = code
	// The shape of release.json has arrays here; a nil slice would be written as null.
	if info.Secrets == nil {
		info.Secrets = []string{}
	}
	if info.KeyDomains == nil {
		info.KeyDomains = []string{}
	}
	rj, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	// release.yml goes beside the Compose file it overrides: every reader runs Compose in deploy/compose and names it there.
	in = append(in, Input{Path: "release.json", Data: append(rj, '\n')}, Input{Path: "deploy/compose/release.yml", Data: relYML})

	version := NextVersion(o.Now, o.Highest)
	min := o.MinVersion
	if min == 0 {
		min = version
	}
	m, err := BuildDir(o.Out, Params{
		Kind: signv1.Kind_KIND_PANEL, Version: version, MinVersion: min,
		CreatedAt: o.Now, ExpiresAt: ExpiryFor(signv1.Kind_KIND_PANEL, o.Now), Tag: o.Info.Release,
	}, in)
	if err != nil {
		return nil, err
	}
	// The pins, the package checks and S5 were made on one read of each file and BuildDir copied a second. Hold
	// the copy to what was checked, as BuildDNSRoot does for its zone, so a file replaced in between (or a link
	// retargeted) cannot put other bytes under the owner's signature.
	if err := holdCopyToChecks(o.Out, m, debSums, compose, relYML, archives); err != nil {
		_ = os.RemoveAll(o.Out)
		_ = os.Remove(UnsignedPath(o.Out))
		return nil, err
	}
	return m, nil
}

// holdCopyToChecks compares what BuildDir wrote with what the checks saw: each .deb entry of the manifest to the
// SHA-256 taken when the package was read, and the image archives of the copy to S5 once more (the tags are in
// the bytes that ship, and the same files are there).
func holdCopyToChecks(out string, m *signv1.Manifest, debSums map[string]string, compose, relYML []byte, archives []string) error {
	seen := 0
	for _, e := range m.Files {
		if !strings.HasPrefix(e.Path, "debs/") {
			continue
		}
		seen++
		if debSums[e.Path] != hex.EncodeToString(e.Sha256) {
			return fmt.Errorf("release: %s changed while the release was being built", e.Path)
		}
	}
	if seen != len(debSums) {
		return errors.New("release: the packages of the release are not the ones that were checked")
	}
	copied, err := releaseArchives(compose, relYML, filepath.Join(out, "images"))
	if err != nil {
		return fmt.Errorf("release: the image archives changed while the release was being built: %w", err)
	}
	if !slices.Equal(copied, archives) {
		return errors.New("release: the image archives of the release are not the ones that were checked")
	}
	return nil
}

// deployFile leaves out of the release what only development and CI use: Go files of the test harness, the
// host tests, the Dockerfiles (the images are built before this step) and the e2e stacks.
func deployFile(rel string) bool {
	switch {
	case strings.HasSuffix(rel, ".go"), strings.HasPrefix(rel, "host/test/"), strings.HasPrefix(rel, "docker/"),
		strings.HasPrefix(rel, "compose/web-placeholder/"), rel == "compose/ci-placeholder.yml":
		return false
	}
	return !(strings.HasPrefix(rel, "compose/e2e") && strings.HasSuffix(rel, ".yml"))
}

func addUnits(o PanelInputs, in *[]Input) error {
	files, err := CollectDir(o.Units)
	if err != nil {
		return err
	}
	have := map[string]bool{}
	for _, f := range files {
		have[f.Path] = true
		*in = append(*in, Input{Path: "host/units/" + f.Path, Src: f.Src})
	}
	for _, need := range RequiredUnits() {
		if !have[need] {
			return fmt.Errorf("release: host/units/ lacks %s", need)
		}
	}
	return nil
}

// addDebs adds the .deb files of dir to the tree. Each pinned package (PinnedDebs) must be there as the file the
// registry pins, byte for byte: the fetch command holds a download to its pin, but nothing else links its cache
// to a later build, so a pinned package copied in by hand, from a mirror or left from an older run is stopped here.
// Every package is amd64 or all, and no package is there twice, so the offline install has one answer per name.
// It returns the SHA-256 of each file as read here, by its path in the release, so the copy can be held to it.
//
// Only the four pinned packages have a known origin. Any other .deb of the directory (chrony, nftables, their
// closure) is taken as the maintainer gathered it with apt, which checks signatures; nothing here ties those
// files to a signed Packages index, and a hand-copied one passes. That gap is open until the gathering is built.
func addDebs(dir string, reg *Sources, in *[]Input) (map[string]string, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.deb"))
	if err != nil {
		return nil, err
	}
	sums := map[string]string{}
	sort.Strings(names)
	type file struct {
		path, pkg string
		size      int64
		sum       string
	}
	byPkg := map[string]file{}
	bySum := map[string]file{}
	for _, p := range names {
		d, err := ReadDeb(p)
		if err != nil {
			return nil, err
		}
		if d.Architecture != "amd64" && d.Architecture != "all" {
			return nil, fmt.Errorf("release: %s is built for %q, and the servers are amd64", filepath.Base(p), d.Architecture)
		}
		if prev, dup := byPkg[d.Package]; dup {
			return nil, fmt.Errorf("release: debs/ holds %s twice (%s and %s)", d.Package, filepath.Base(prev.path), filepath.Base(p))
		}
		size, sum, err := hashFile(p)
		if err != nil {
			return nil, err
		}
		f := file{p, d.Package, size, sum}
		byPkg[d.Package] = f
		bySum[sum] = f
		sums["debs/"+filepath.Base(p)] = sum
		*in = append(*in, Input{Path: "debs/" + filepath.Base(p), Src: p})
	}
	pinned := map[string]bool{}
	for _, src := range reg.Inputs {
		if src.Kind != KindFile || src.Feeds != FeedsPanelDebs {
			continue
		}
		if !src.Pinned() {
			return nil, fmt.Errorf("%w: %s feeds debs/", ErrNotPinned, src.Name)
		}
		f, ok := bySum[src.SHA256]
		if !ok || f.size != src.Size {
			return nil, fmt.Errorf("release: debs/ holds no file with the pinned size and SHA-256 of %s", src.Name)
		}
		pinned[f.pkg] = true
	}
	for _, need := range PinnedDebs() {
		if !pinned[need] {
			return nil, fmt.Errorf("release: %s is not pinned by an input of the registry that feeds debs/", need)
		}
	}
	for _, need := range RequiredDebs() {
		if _, ok := byPkg[need]; !ok {
			return nil, fmt.Errorf("release: debs/ holds no %s", need)
		}
	}
	return sums, nil
}

func hashFile(path string) (int64, string, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, "", err
	}
	defer f.Close()
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return 0, "", err
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// refuseRuntimeState stops a build that would carry a file the running stack or the maintainer's machine wrote
// into the repository: the hub's NTS leaf and key, the chrony mark, the bundles the hub serves, the e2e output,
// any secrets directory and any .env file but the example. They are all git-ignored, so a review of the commit
// never shows them, and the builder reads the working tree and not git. rel is slash-separated from the repository.
func refuseRuntimeState(rel string) error {
	parts := strings.Split(rel, "/")
	base := parts[len(parts)-1]
	state := false
	switch {
	case base == ".env" || (strings.HasPrefix(base, ".env.") && base != ".env.example"):
		state = true
	case strings.HasPrefix(rel, "deploy/chrony/nts/"), strings.HasPrefix(rel, "deploy/chrony/nts-mark/"):
		state = base != ".gitignore"
	case strings.HasPrefix(rel, "deploy/bundles/"):
		state = rel != "deploy/bundles/README.md"
	case strings.HasPrefix(rel, "deploy/compose/e2e-out/"):
		state = true
	}
	for _, p := range parts[:len(parts)-1] {
		state = state || p == "secrets"
	}
	if state {
		return fmt.Errorf("release: %s is runtime state or a secret, not part of the repository; build from a clean checkout", rel)
	}
	return nil
}

// addBundles verifies each signed file of o.Bundles against root.json and adds it. Every kind of PanelKinds
// must be there once; the node version it returns is the one release.json names.
func addBundles(o PanelInputs, root *signv1.Root, in *[]Input) (uint64, error) {
	names, err := filepath.Glob(filepath.Join(o.Bundles, "*.ctrlz"))
	if err != nil {
		return 0, err
	}
	sort.Strings(names)
	got := map[signv1.Kind]string{}
	var nodeVersion uint64
	for _, p := range names {
		m, err := ReadBundleFile(p, root, signv1.Kind_KIND_UNSPECIFIED, o.Now)
		if err != nil {
			return 0, fmt.Errorf("release: %s: %w", filepath.Base(p), err)
		}
		want := fmt.Sprintf("%s-%d.ctrlz", strings.ToLower(strings.TrimPrefix(m.Kind.String(), "KIND_")), m.Version)
		if filepath.Base(p) != want {
			return 0, fmt.Errorf("release: %s holds %s", filepath.Base(p), want)
		}
		listed := false
		for _, k := range PanelKinds() {
			listed = listed || k == m.Kind
		}
		if !listed {
			return 0, fmt.Errorf("release: %s is a kind the panel file does not carry", filepath.Base(p))
		}
		if prev, dup := got[m.Kind]; dup {
			return 0, fmt.Errorf("release: %s and %s are the same kind", filepath.Base(prev), filepath.Base(p))
		}
		got[m.Kind] = p
		if m.Kind == signv1.Kind_KIND_NODE {
			nodeVersion = m.Version
		}
		*in = append(*in, Input{Path: "bundles/" + filepath.Base(p), Src: p})
	}
	for _, k := range PanelKinds() {
		if got[k] == "" {
			return 0, fmt.Errorf("release: bundles/ holds no %s bundle", strings.ToLower(strings.TrimPrefix(k.String(), "KIND_")))
		}
	}
	return nodeVersion, nil
}

// ReadBundleFile reads a .ctrlz file with the reader a server uses and returns its verified manifest. want 0
// is any kind. Nothing is written.
func ReadBundleFile(path string, root *signv1.Root, want signv1.Kind, now int64) (*signv1.Manifest, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return manifest.ReadArchive(f, root, want, now,
		func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return discard{}, nil })
}

// migrationCode is the code of the release: the highest migration of the Postgres set that ships in it, read by the same
// function the binaries use for migrate.Code(), so the two cannot differ.
func migrationCode(repo string) (int64, error) {
	code, err := schemacompat.CodeOf(os.DirFS(filepath.Join(repo, "migrations", "postgres")))
	if err != nil {
		return 0, fmt.Errorf("release: the migrations of the tree cannot be read: %w", err)
	}
	if code < 1 {
		return 0, errors.New("release: the tree holds no numbered migration, so the release has no code")
	}
	return code, nil
}

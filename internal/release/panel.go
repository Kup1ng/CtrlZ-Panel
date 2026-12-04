package release

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// ReleaseInfo is release.json (p7-admin-ops 10.2). The upgrade grammar is P7's, so the builder owns only the
// shape: the fields a maintainer states come from a file, and Release and NodeVersion are filled by the build,
// because they are facts about the tree and a hand-written one would drift.
type ReleaseInfo struct {
	Release     string   `json:"release"`
	MinFrom     string   `json:"min_from"`
	Code        string   `json:"code"`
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
	if ri.MinFreeGiB < 1 || ri.MinFreeGiB > 4096 {
		return errors.New("release: min_free_gib is 1 to 4096")
	}
	if ri.MinFrom != "" && !versionRe.MatchString(ri.MinFrom) {
		return errors.New("release: min_from is not a version")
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

// RequiredUnits are the files of P6 under host/units/ (9.1), each by its path below /etc/systemd/system/. The
// build fails when one is missing, so a release that cannot start itself at boot or renew its certificates is
// not made.
func RequiredUnits() []string {
	return []string{
		"ctrlz-panel.service", "ctrlz-cert-apply.service", "ctrlz-cert-apply.timer",
		"ctrlz-firewall.service", "ctrlz-firewall.timer", "ctrlz-firewall.path", "ctrlz-firewall-boot.service",
		"docker.service.d/ctrlz-firewall.conf",
	}
}

// RequiredDebs are the packages of the panel's debs/ (an install runs offline).
func RequiredDebs() []string {
	return []string{"docker-ce", "docker-ce-cli", "containerd.io", "docker-compose-plugin", "chrony", "nftables"}
}

// hostScripts are the scripts of scripts/ that run on the host.
func hostScripts() []string {
	return []string{"gen-secrets.sh", "domain-apply.sh", "rotate-spool-key.sh"}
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
	if err := CheckRelease(compose, relYML, o.Images); err != nil {
		return nil, err
	}
	var in []Input
	add := func(dir, prefix string, keep func(rel string) bool) error {
		files, err := CollectDir(dir)
		if err != nil {
			return err
		}
		for _, f := range files {
			if keep == nil || keep(f.Path) {
				in = append(in, Input{Path: prefix + f.Path, Src: f.Src})
			}
		}
		return nil
	}
	if err := add(filepath.Join(o.Repo, "deploy"), "deploy/", deployFile); err != nil {
		return nil, err
	}
	for _, d := range []string{"migrations/postgres/bootstrap", "internal/ratelimit/lua", "content/fa/tech", "content/en/tech"} {
		if err := add(filepath.Join(o.Repo, filepath.FromSlash(d)), d+"/", nil); err != nil {
			return nil, err
		}
	}
	for _, s := range hostScripts() {
		in = append(in, Input{Path: "scripts/" + s, Src: filepath.Join(o.Repo, "scripts", s)})
	}
	if err := add(o.Images, "images/", func(rel string) bool { return strings.HasSuffix(rel, ".tar") && !strings.Contains(rel, "/") }); err != nil {
		return nil, err
	}
	if err := addUnits(o, &in); err != nil {
		return nil, err
	}
	in = append(in, Input{Path: "host/ctrlz", Src: o.HostTool}, Input{Path: "THIRD_PARTY_NOTICES", Src: o.Notices})
	debs, err := addDebs(o.Debs, &in)
	if err != nil {
		return nil, err
	}
	for _, need := range RequiredDebs() {
		if !debs[need] {
			return nil, fmt.Errorf("release: debs/ holds no %s", need)
		}
	}
	nodeVersion, err := addBundles(o, root, &in)
	if err != nil {
		return nil, err
	}
	info := o.Info
	info.NodeVersion = nodeVersion
	rj, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return nil, err
	}
	in = append(in, Input{Path: "release.json", Data: append(rj, '\n')}, Input{Path: "release.yml", Data: relYML})

	version := NextVersion(o.Now, o.Highest)
	min := o.MinVersion
	if min == 0 {
		min = version
	}
	return BuildDir(o.Out, Params{
		Kind: signv1.Kind_KIND_PANEL, Version: version, MinVersion: min,
		CreatedAt: o.Now, ExpiresAt: ExpiryFor(signv1.Kind_KIND_PANEL, o.Now), Tag: o.Info.Release,
	}, in)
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

func addDebs(dir string, in *[]Input) (map[string]bool, error) {
	names, err := filepath.Glob(filepath.Join(dir, "*.deb"))
	if err != nil {
		return nil, err
	}
	have := map[string]bool{}
	for _, p := range names {
		d, err := ReadDeb(p)
		if err != nil {
			return nil, err
		}
		have[d.Package] = true
		*in = append(*in, Input{Path: "debs/" + filepath.Base(p), Src: p})
	}
	return have, nil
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

package vmlab

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
)

// These tests hold the lab's input scripts (lab-inputs.sh, release-debs.sh, lab-release.sh) to the rules they exist for: nothing is
// downloaded before the owner was told (fixed rule 4), and the release they make is the shape `ctrlz-release build panel` accepts.
// They run bash on the refusing paths and, for lab-release.sh, on stand-in tools, so they start no container and fetch nothing.

func repoPath(t *testing.T, rel ...string) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join(append([]string{"..", ".."}, rel...)...))
	if err != nil {
		t.Fatal(err)
	}
	return filepath.ToSlash(p)
}

type bashRun struct {
	code           int
	stdout, stderr string
}

func runBashFile(t *testing.T, env []string, script string, args ...string) bashRun {
	t.Helper()
	sh := bashPath(t)
	cmd := exec.Command(sh, append([]string{script}, args...)...)
	cmd.Env = append(os.Environ(), "VMLAB_SUDO=")
	cmd.Env = append(cmd.Env, env...)
	var o, e bytes.Buffer
	cmd.Stdout, cmd.Stderr = &o, &e
	r := bashRun{}
	if err := cmd.Run(); err != nil {
		ee, ok := err.(*exec.ExitError)
		if !ok {
			t.Fatalf("bash cannot be run: %v", err)
		}
		r.code = ee.ExitCode()
	}
	r.stdout, r.stderr = o.String(), e.String()
	return r
}

func writeExec(t *testing.T, path, text string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(text), 0o755); err != nil {
		t.Fatal(err)
	}
}

type announcedRow struct{ name, what, source, size, day string }

func readAnnounced(t *testing.T, path string) []announcedRow {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var rows []announcedRow
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if l == "" || strings.HasPrefix(l, "#") {
			continue
		}
		f := strings.Split(l, "\t")
		if len(f) != 5 {
			t.Fatalf("a row of announced.tsv has %d fields, want 5: %q", len(f), l)
		}
		rows = append(rows, announcedRow{f[0], f[1], f[2], f[3], f[4]})
	}
	return rows
}

// The file the orchestrator edits has one shape, each name once, and a day only in the form the scripts compare.
func TestAnnouncedFileIsWellFormed(t *testing.T) {
	day := regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	seen := map[string]bool{}
	rows := readAnnounced(t, repoPath(t, "tools", "release", "announced.tsv"))
	if len(rows) == 0 {
		t.Fatal("announced.tsv has no row")
	}
	for _, r := range rows {
		if seen[r.name] {
			t.Errorf("%s appears twice", r.name)
		}
		seen[r.name] = true
		if r.what == "" || r.source == "" || r.size == "" {
			t.Errorf("%s: a row says what, where from and how big the download is, so the owner can be told", r.name)
		}
		if r.day != "" && !day.MatchString(r.day) {
			t.Errorf("%s: the announced column is %q, a day is YYYY-MM-DD", r.name, r.day)
		}
	}
}

var requireCall = regexp.MustCompile(`announced_require\s+"\$ANNOUNCED"\s+([a-z0-9 -]+)`)

// Every row of announced.tsv is read by a script before it downloads, and every name a script asks for has a row: a download added
// to a script without a row, or a row nobody reads, shows here and not in the first real run.
func TestEveryDownloadRowIsGatedByAScript(t *testing.T) {
	text := ""
	for _, f := range []string{"scripts/vmlab/lab-inputs.sh", "scripts/release-debs.sh", "scripts/vmlab/vmlab.sh"} {
		b, err := os.ReadFile(repoPath(t, filepath.FromSlash(f)))
		if err != nil {
			t.Fatal(err)
		}
		text += string(b) + "\n"
	}
	asked := map[string]bool{}
	for _, m := range requireCall.FindAllStringSubmatch(text, -1) {
		for _, n := range strings.Fields(m[1]) {
			asked[n] = true
		}
	}
	rows := readAnnounced(t, repoPath(t, "tools", "release", "announced.tsv"))
	have := map[string]bool{}
	for _, r := range rows {
		have[r.name] = true
		if !asked[r.name] {
			t.Errorf("no script calls announced_require for %s", r.name)
		}
	}
	var extra []string
	for n := range asked {
		if !have[n] {
			extra = append(extra, n)
		}
	}
	sort.Strings(extra)
	if len(extra) > 0 {
		t.Errorf("announced_require names %v, which have no row in announced.tsv", extra)
	}
	// Each download command stands after a gate in its own file: lab-inputs.sh calls do_gate before anything else in do_build, and
	// release-debs.sh calls announced_require first in gather.
	inputs, _ := os.ReadFile(repoPath(t, "scripts", "vmlab", "lab-inputs.sh"))
	i := strings.Index(string(inputs), "do_build() {")
	if i < 0 || !strings.HasPrefix(strings.TrimLeft(string(inputs)[i+len("do_build() {"):], " \n"), "do_gate") {
		t.Error("do_build does not start with do_gate")
	}
	// vmlab.sh downloads the cloud image in fetch_image, reached by `image` and `run` without lab-inputs.sh (LAB-r1-1). Only a
	// download is announced (fixed rule 4), so the gate stands after the two branches that read a file already on disk and before
	// the first command that removes or fetches anything (LAB r2 moved it there; the first version gated the on-disk branches too).
	vm, _ := os.ReadFile(repoPath(t, "scripts", "vmlab", "vmlab.sh"))
	j := strings.Index(string(vm), "fetch_image() {")
	if j < 0 {
		t.Fatal("vmlab.sh has no fetch_image")
	}
	body := strings.SplitN(string(vm)[j:], "\n}\n", 2)[0]
	g := strings.Index(body, `announced_require "$ANNOUNCED" cloud-image`)
	if g < 0 {
		t.Fatal("fetch_image does not call announced_require for cloud-image")
	}
	if d := strings.Index(body, "curl "); d < 0 || g > d {
		t.Error("fetch_image calls announced_require for cloud-image after it downloads")
	}
	if r := strings.Index(body, "rm -f"); r < 0 || g > r {
		t.Error("fetch_image calls announced_require for cloud-image after it removes the image on disk")
	}
	if f := strings.Index(body, `[ -n "$file" ]`); f < 0 || g < f {
		t.Error("fetch_image gates the VMLAB_IMAGE_FILE branch, which fetches nothing")
	}
}

const sourcesFake = `#!/usr/bin/env bash
# a stand-in for ctrlz-release: the table of ` + "`sources`" + `
[ "$1" = sources ] || exit 9
printf '%s\n' "$FAKE_SOURCES"
`

func tsv(rows ...string) string { return strings.Join(rows, "\n") }

// With the announcements empty, lab-inputs.sh stops with 70 and names every download that has none, and nothing is made. With them
// written but a source of sources.yaml unpinned or unannounced it stops with 70 again, and only when everything is told does the
// gate pass. A day in the future is no announcement.
func TestLabInputsGateStopsWithSeventyUntilEverythingIsAnnounced(t *testing.T) {
	tmp := t.TempDir()
	fake := filepath.ToSlash(filepath.Join(tmp, "ctrlz-release"))
	writeExec(t, fake, sourcesFake)
	rel := filepath.ToSlash(filepath.Join(tmp, "rel"))
	script := repoPath(t, "scripts", "vmlab", "lab-inputs.sh")
	good := tsv("xray\tfile\tannounced\tpinned", "docker-ce\tfile\tannounced\tpinned", "image-postgres\timage\tannounced\timage-pin-in-compose")
	rows := func(day string) string {
		var b strings.Builder
		for _, n := range []string{"cloud-image", "apt-image", "apt-debs", "root-zone"} {
			b.WriteString(n + "\twhat\tsource\t1 MB\t" + day + "\n")
		}
		return b.String()
	}
	run := func(announced, sources string) bashRun {
		af := filepath.ToSlash(filepath.Join(tmp, "announced.tsv"))
		if err := os.WriteFile(af, []byte(announced), 0o644); err != nil {
			t.Fatal(err)
		}
		return runBashFile(t, []string{"RELEASE_ANNOUNCED=" + af, "VMLAB_RELEASE_BIN=" + fake, "FAKE_SOURCES=" + sources}, script, "gate", "--out", rel)
	}

	r := run(rows(""), good)
	if r.code != 70 {
		t.Fatalf("empty announcements: exit %d, stderr %q", r.code, r.stderr)
	}
	for _, n := range []string{"cloud-image", "apt-image", "apt-debs", "root-zone"} {
		if !strings.Contains(r.stderr, n+" is not announced") {
			t.Errorf("the refusal does not name %s: %q", n, r.stderr)
		}
	}
	if r := run(rows("2999-01-01"), good); r.code != 70 || !strings.Contains(r.stderr, "after today") {
		t.Errorf("a day in the future: exit %d, stderr %q", r.code, r.stderr)
	}
	if r := run(rows("not a day"), good); r.code != 70 {
		t.Errorf("a column that is no day: exit %d", r.code)
	}
	// One name left out of the file is as bad as an empty one.
	missing := strings.Replace(rows("2026-12-01"), "root-zone\twhat\tsource\t1 MB\t2026-12-01\n", "", 1)
	if r := run(missing, good); r.code != 70 || !strings.Contains(r.stderr, "root-zone has no row") {
		t.Errorf("a missing row: exit %d, stderr %q", r.code, r.stderr)
	}
	// sources.yaml: an unannounced input, and a file input that is announced and not pinned.
	if r := run(rows("2026-12-01"), good+"\nimage-valkey\timage\tunannounced\timage-pin-in-compose"); r.code != 70 || !strings.Contains(r.stderr, "image-valkey is not announced") {
		t.Errorf("an unannounced image: exit %d, stderr %q", r.code, r.stderr)
	}
	if r := run(rows("2026-12-01"), good+"\ndocker-ce-cli\tfile\tannounced\tunpinned"); r.code != 70 || !strings.Contains(r.stderr, "docker-ce-cli is announced but not pinned") {
		t.Errorf("an unpinned file: exit %d, stderr %q", r.code, r.stderr)
	}
	if r := run(rows("2026-12-01"), good); r.code != 0 {
		t.Errorf("everything announced and pinned: exit %d, stderr %q", r.code, r.stderr)
	}
}

// release-debs.sh gathers nothing without the announcement, and refuses an image that is not pinned by digest before it starts a
// container. No container runtime is needed for either: both refusals come first.
func TestReleaseDebsRefusesWithoutAnAnnouncementOrADigest(t *testing.T) {
	tmp := t.TempDir()
	script := repoPath(t, "scripts", "release-debs.sh")
	out := filepath.ToSlash(filepath.Join(tmp, "out"))
	af := filepath.ToSlash(filepath.Join(tmp, "announced.tsv"))
	write := func(day string) {
		if err := os.WriteFile(af, []byte("apt-image\tw\ts\t1 MB\t"+day+"\napt-debs\tw\ts\t1 MB\t"+day+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	digest := "@sha256:" + strings.Repeat("a", 64)
	write("")
	r := runBashFile(t, []string{"RELEASE_ANNOUNCED=" + af, "RELEASE_APT_IMAGE=ubuntu:24.04" + digest}, script, "gather", "--out", out)
	if r.code != 70 || !strings.Contains(r.stderr, "apt-image is not announced") || !strings.Contains(r.stderr, "apt-debs is not announced") {
		t.Fatalf("unannounced: exit %d, stderr %q", r.code, r.stderr)
	}
	write("2026-12-01")
	for _, img := range []string{"", "ubuntu:24.04", "ubuntu:latest" + digest, "ubuntu:24.04@sha256:abc", "ubuntu:24.04@sha256:" + strings.Repeat("G", 64), "evil/ubuntu:24.04" + digest} {
		r := runBashFile(t, []string{"RELEASE_ANNOUNCED=" + af, "RELEASE_APT_IMAGE=" + img}, script, "gather", "--out", out)
		if r.code != 1 || !strings.Contains(r.stderr, "RELEASE_APT_IMAGE") {
			t.Errorf("image %q: exit %d, stderr %q", img, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused gather made its output directory")
	}
}

// ---- lab-release.sh on stand-in tools -----------------------------------------------------------------------------------------

// fakeTool is every tool lab-release.sh calls, in one script that writes the files the real one would and logs each call, so the test
// can read what the release script asked for: the names it gave the bundles, the --highest it passed, who signed what.
const fakeTool = `#!/usr/bin/env bash
set -eu
me=$(basename "$0")
echo "$me $*" >>"$FAKE_LOG"
next_version() { # HIGHEST: a clock number, one above HIGHEST when that is not behind
  local v=202612170000
  [ "$1" -lt "$v" ] || v=$(( $1 + 1 ))
  echo "$v"
}
opt() { local n=$1; shift; while [ $# -gt 0 ]; do [ "$1" = "--$n" ] && { echo "$2"; return; }; shift; done; echo; }
case $me in
  ctrlz)
    case "$1 $2" in
      "root keygen") out=$(opt out "$@"); echo k >"$out"; echo p >"$out.pub" ;;
      "root init") d=$(opt out-dir "$@"); mkdir -p "$d"; for i in 1 2 3; do echo k >"$d/root-$i.key"; done; echo '{}' >"$d/root.json" ;;
      "root rotate") echo r >"$(opt out "$@")" ;;
      "root sign-manifest") echo s >"$(opt out "$@")" ;;
      *) exit 9 ;;
    esac ;;
  ctrlz-release)
    case $1 in
      build)
        case $2 in
          dir) d=$(opt out "$@"); h=$(opt highest "$@"); mkdir -p "$d"; echo '{}' >"$d.manifest.unsigned.json"
               echo "1 files, version $(next_version "${h:-0}"), unsigned manifest $d.manifest.unsigned.json" ;;
          dnsroot) d=$(opt out "$@"); h=$(opt highest "$@"); mkdir -p "$d"; echo '{}' >"$d.manifest.unsigned.json"
               echo "serial 1, version $(next_version "${h:-0}"), unsigned manifest $d.manifest.unsigned.json" ;;
          panel) b=$(opt bundles "$@"); ls "$b" >"$FAKE_TREE"; d=$(opt out "$@"); mkdir -p "$d"; echo '{}' >"$d.manifest.unsigned.json" ;;
          *) exit 9 ;;
        esac ;;
      pack) [ -z "${FAKE_PACK_FAIL:-}" ] || { echo "pack refused" >&2; exit 5; }; echo p >"$(opt out "$@")" ;;
      *) exit 9 ;;
    esac ;;
  mkreserved) echo m >"$(opt out "$@")" ;;
esac
`

type labRelease struct {
	rel, inputs, log, tree string
}

func newLabRelease(t *testing.T) labRelease {
	l, r := buildLabRelease(t, nil)
	if r.code != 0 {
		t.Fatalf("lab-release.sh build: exit %d\n%s", r.code, r.stderr)
	}
	return l
}

// buildLabRelease runs lab-release.sh build over the fake tools and returns what it did; extra is added to the environment.
func buildLabRelease(t *testing.T, extra []string) (labRelease, bashRun) {
	t.Helper()
	tmp := t.TempDir()
	l := labRelease{
		rel:    filepath.ToSlash(filepath.Join(tmp, "rel")),
		inputs: filepath.ToSlash(filepath.Join(tmp, "inputs")),
		log:    filepath.ToSlash(filepath.Join(tmp, "calls.log")),
		tree:   filepath.ToSlash(filepath.Join(tmp, "tree.txt")),
	}
	for _, n := range []string{"ctrlz", "ctrlz-release", "mkreserved"} {
		writeExec(t, l.rel+"/tools/"+n, fakeTool)
	}
	pubs := filepath.ToSlash(filepath.Join(tmp, "pubs"))
	for _, n := range []string{"policy_key_pub", "catalog_key_pub"} {
		writeExec(t, pubs+"/"+n, "x")
	}
	mk := func(dirs []string, files map[string]string) {
		for _, d := range dirs {
			if err := os.MkdirAll(l.inputs+"/"+d, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		for f, c := range files {
			writeExec(t, l.inputs+"/"+f, c)
		}
	}
	mk([]string{"images", "debs", "kinds/filters", "kinds/services", "kinds/geoip", "kinds/unbound", "kinds/os_debs", "kinds/unbound-new",
		"kinds/unbound-bad", "prebuilt/node", "prebuilt/node-next", "prebuilt/xray", "prebuilt/xray-next"},
		map[string]string{
			"release-info.json": "{}", "THIRD_PARTY_NOTICES": "x", "dnsroot/root.zone": "z", "dnsroot/dns-root-data.deb": "d",
			"prebuilt/node.version": "202612171200\n", "prebuilt/node-next.version": "202612171201\n",
			"prebuilt/xray.version": "202612171200\n", "prebuilt/xray-next.version": "202612171201\n",
			"prebuilt/node.manifest.unsigned.json": "{}", "prebuilt/node-next.manifest.unsigned.json": "{}",
			"prebuilt/xray.manifest.unsigned.json": "{}", "prebuilt/xray-next.manifest.unsigned.json": "{}",
		})
	r := runBashFile(t, append([]string{"FAKE_LOG=" + l.log, "FAKE_TREE=" + l.tree, "VMLAB_INPUTS=" + l.inputs, "TMPDIR=" + tmp}, extra...),
		repoPath(t, "scripts", "vmlab", "lab-release.sh"), "build", "--out", l.rel, "--host-pubs", pubs)
	return l, r
}

func (l labRelease) names(t *testing.T, dir string) []string {
	t.Helper()
	es, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var out []string
	for _, e := range es {
		out = append(out, e.Name())
	}
	sort.Strings(out)
	return out
}

// `ctrlz-release build panel` takes a bundle named <kind>-<version>.ctrlz, once for each of the six kinds, and nothing else
// (internal/release addBundles). A tree built from files named after the kind alone is refused at the first real run.
func TestLabReleasePutsTheSixKindsIntoThePanelTreeUnderTheirOwnNames(t *testing.T) {
	l := newLabRelease(t)
	b, err := os.ReadFile(l.tree)
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(b))
	re := regexp.MustCompile(`^(dnsroot|filters|geoip|node|services|xray)-(\d{12})\.ctrlz$`)
	kinds := map[string]string{}
	for _, n := range got {
		m := re.FindStringSubmatch(n)
		if m == nil {
			t.Fatalf("the panel tree holds %q, which build panel refuses", n)
		}
		kinds[m[1]] = m[2]
	}
	if len(got) != 6 || len(kinds) != 6 {
		t.Fatalf("the tree holds %v, want one file of each of six kinds", got)
	}
	if kinds["node"] != "202612171200" || kinds["xray"] != "202612171200" {
		t.Errorf("node and xray are named after the version their manifests carry, got %v", kinds)
	}
}

// The files the import step reads: the numbered file of each kind it imports is one version above the one in the tree, and the two
// reserved files and the two unbound upgrade files exist.
func TestLabReleaseMakesAHigherVersionOfEachImportedKind(t *testing.T) {
	l := newLabRelease(t)
	tree, _ := os.ReadFile(l.tree)
	inTree := map[string]uint64{}
	for _, n := range strings.Fields(string(tree)) {
		m := regexp.MustCompile(`^([a-z_]+)-(\d+)\.ctrlz$`).FindStringSubmatch(n)
		var v uint64
		for _, c := range m[2] {
			v = v*10 + uint64(c-'0')
		}
		inTree[m[1]] = v
	}
	more := l.names(t, l.rel+"/bundles")
	for _, k := range []string{"filters", "services", "geoip", "dnsroot", "node", "xray"} {
		var top uint64
		for _, n := range more {
			if m := regexp.MustCompile(`^` + k + `-(\d+)\.ctrlz$`).FindStringSubmatch(n); m != nil {
				var v uint64
				for _, c := range m[1] {
					v = v*10 + uint64(c-'0')
				}
				if v > top {
					top = v
				}
			}
		}
		if top <= inTree[k] {
			t.Errorf("%s: the file to import has version %d, not above %d of the tree: the lab waits for a higher version and would time out", k, top, inTree[k])
		}
	}
	for _, want := range []string{"unbound-new.ctrlz", "unbound-bad.ctrlz", "reserved-certs.ctrlz", "reserved-images.ctrlz"} {
		found := false
		for _, n := range more {
			found = found || n == want
		}
		if !found {
			t.Errorf("bundles/ has no %s: %v", want, more)
		}
	}
	// The numbered unbound and os_debs files are the first of their kinds (step_import_kinds takes `kind-[0-9]*`).
	for _, k := range []string{"unbound", "os_debs"} {
		ok := false
		for _, n := range more {
			ok = ok || regexp.MustCompile(`^`+k+`-\d+\.ctrlz$`).MatchString(n)
		}
		if !ok {
			t.Errorf("bundles/ has no numbered %s file", k)
		}
	}
}

// Every --highest the script gives is a clock number or a version it just made: the first release of the lab passed 99999999999999 to
// make unbound-new "higher", and pack refuses a version dated more than a day ahead. unbound-new is built above unbound and
// unbound-bad above unbound-new, which is what the rollback step needs.
func TestLabReleaseNeverAsksForAVersionFromTheFuture(t *testing.T) {
	l := newLabRelease(t)
	b, _ := os.ReadFile(l.log)
	hi := regexp.MustCompile(`--highest (\d+)`)
	for _, m := range hi.FindAllStringSubmatch(string(b), -1) {
		if len(m[1]) > 13 {
			t.Errorf("a build asked for --highest %s, which is not a clock number: the version it makes would be refused as dated ahead", m[1])
		}
	}
	var unboundNew, unboundBad string
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.Contains(line, "build dir --kind unbound ") {
			continue
		}
		m := hi.FindStringSubmatch(line)
		switch {
		case strings.Contains(line, "kinds/unbound-new"):
			unboundNew = m[1]
		case strings.Contains(line, "kinds/unbound-bad"):
			unboundBad = m[1]
		}
	}
	// The fake numbers unbound 202612170000, so new is built above that and bad above new's own version.
	if unboundNew != "202612170000" || unboundBad != "202612170001" {
		t.Errorf("unbound-new was built above %q and unbound-bad above %q, want 202612170000 and 202612170001", unboundNew, unboundBad)
	}
}

// The reserved files are signed by the role that owns the kind: certs by the offline catalog key alone, images by two root keys.
func TestLabReleaseSignsTheReservedKindsWithTheirOwnRole(t *testing.T) {
	l := newLabRelease(t)
	b, _ := os.ReadFile(l.log)
	var certs, images string
	for _, line := range strings.Split(string(b), "\n") {
		if strings.HasPrefix(line, "mkreserved --kind certs") {
			certs = line
		}
		if strings.HasPrefix(line, "mkreserved --kind images") {
			images = line
		}
	}
	if strings.Count(certs, "--key ") != 1 || !strings.Contains(certs, "catalog_offline.key") {
		t.Errorf("certs is signed with %q, want the catalog_offline key alone", certs)
	}
	if strings.Count(images, "--key ") != 2 || !strings.Contains(images, "root-1.key") || !strings.Contains(images, "root-2.key") {
		t.Errorf("images is signed with %q, want root keys 1 and 2", images)
	}
}

// LAB-r1-2: make_bundle and make_named run inside $(...), where bash ignores errexit. A pack that refuses must still stop the build
// with a message, not leave a bundle missing for the later import step to find after the machines are up.
func TestLabReleaseStopsWhenAPackFails(t *testing.T) {
	_, r := buildLabRelease(t, []string{"FAKE_PACK_FAIL=1"})
	if r.code == 0 {
		t.Fatalf("lab-release.sh build exited 0 although every pack failed\n%s", r.stdout)
	}
	if !strings.Contains(r.stderr, "sign or pack") {
		t.Errorf("the refusal does not say which step failed: %q", r.stderr)
	}
	if strings.Contains(r.stdout, "panel.ctrlz in") {
		t.Errorf("the build went on to the panel bundle: %q", r.stdout)
	}
}

// LAB-r1-3: `pins` must not read an unreadable sources.yaml as "nothing to pin". A ctrlz-release that fails stops it with 70, and
// one that lists an unannounced input still names it.
func TestLabInputsPinsStopsWhenTheSourcesCannotBeRead(t *testing.T) {
	tmp := t.TempDir()
	script := repoPath(t, "scripts", "vmlab", "lab-inputs.sh")
	rel := filepath.ToSlash(filepath.Join(tmp, "rel"))
	bad := filepath.ToSlash(filepath.Join(tmp, "bad-release"))
	writeExec(t, bad, "#!/usr/bin/env bash\necho 'sources.yaml: parse error' >&2\nexit 3\n")
	r := runBashFile(t, []string{"VMLAB_RELEASE_BIN=" + bad}, script, "pins", "--out", rel)
	if r.code != 70 || !strings.Contains(r.stderr, "could not read") {
		t.Errorf("a failing ctrlz-release: exit %d, stderr %q, want 70", r.code, r.stderr)
	}
	fake := filepath.ToSlash(filepath.Join(tmp, "ctrlz-release"))
	writeExec(t, fake, sourcesFake)
	r = runBashFile(t, []string{"VMLAB_RELEASE_BIN=" + fake, "FAKE_SOURCES=xray\tfile\tunannounced\tunpinned"}, script, "pins", "--out", rel)
	if r.code != 70 || !strings.Contains(r.stderr, "xray is not announced") {
		t.Errorf("an unannounced input: exit %d, stderr %q", r.code, r.stderr)
	}
	r = runBashFile(t, []string{"VMLAB_RELEASE_BIN=" + fake, "FAKE_SOURCES="}, script, "pins", "--out", rel)
	if r.code != 70 {
		t.Errorf("an empty table: exit %d, stderr %q, want 70", r.code, r.stderr)
	}
}

// The name of a lab release is the one the builder, the host's order of releases and the audit log accept at once (p7-admin-ops 10.9,
// 12(g) and 14(g)): dotted decimal of two or three numbers of at most three digits, higher for a later build, and below any real release.
// The first name this script made, 0.<yyyymmdd>.<hhmmss>, passed the host's order and failed ValidName, so the lab build was refused.
// Mutation: going back to the date and the time in lab-name.sh fails ValidName on the first row.
func TestLabReleaseNameIsAValidReleaseName(t *testing.T) {
	sh := bashPath(t)
	name := func(epoch string) string {
		out, err := exec.Command(sh, "-c", `. "$1"; lab_release_name "$2"`, "x", repoPath(t, "scripts", "vmlab", "lab-name.sh"), epoch).Output()
		if err != nil {
			t.Fatalf("lab_release_name %s: %v", epoch, err)
		}
		return strings.TrimSpace(string(out))
	}
	// 2026-12-20T10:15:30Z, 200 s later (the name moves every 100 s), a day later, 2027-12-31T23:59:59Z.
	var prev string
	for _, epoch := range []string{"1797761730", "1797761930", "1797848130", "1830297599"} {
		n := name(epoch)
		if !release.ValidName(n) {
			t.Errorf("epoch %s gives %q, which release.ValidName refuses", epoch, n)
		}
		if c, err := release.CompareVersions(n, "26.0.0"); err != nil || c >= 0 {
			t.Errorf("%q is not below a real release: %d %v", n, c, err)
		}
		if prev != "" {
			if c, err := release.CompareVersions(prev, n); err != nil || c >= 0 {
				t.Errorf("%q is not above %q: %d %v", n, prev, c, err)
			}
		}
		prev = n
	}
	// Day 1000 after 2026-01-01 (2028-09-27) is the first with a four-digit number, which ValidName refuses: the script must stop there with a
	// line, not hand the builder a name it will refuse later (F5 of W22 C3). The last good day still works.
	if n := name("1853625599"); !release.ValidName(n) { // 2028-09-26T23:59:59Z, day 999
		t.Errorf("the last day gives %q, which release.ValidName refuses", n)
	}
	out, err := exec.Command(sh, "-c", `. "$1"; lab_release_name "$2"`, "x", repoPath(t, "scripts", "vmlab", "lab-name.sh"), "1853625600").CombinedOutput()
	if err == nil || strings.HasPrefix(strings.TrimSpace(string(out)), "0.") || !strings.Contains(string(out), "outside 0..999") {
		t.Errorf("day 1000 must fail with a line that says why: %v, %q", err, out)
	}
}

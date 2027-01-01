package vmlab

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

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
		for _, n := range []string{"cloud-image", "apt-image", "apt-debs", "server-manifest", "root-zone"} {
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
	for _, n := range []string{"cloud-image", "apt-image", "apt-debs", "server-manifest", "root-zone"} {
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

// `build` writes the commit of the Node checkout it was given into the release directory, where vmlab.sh reads it for
// meta.env; a directory that is no checkout stops it before anything is fetched. The build then stops at the next thing it
// lacks, the release's name, which is past the point under test. Mutations caught: no NODE_COMMIT written, a commit written
// for a directory with no .git (git would answer with that of a repository above it), and one left over from an earlier build.
func TestLabInputsBuildRecordsTheNodeCommit(t *testing.T) {
	tmp := t.TempDir()
	fake := filepath.ToSlash(filepath.Join(tmp, "ctrlz-release"))
	writeExec(t, fake, sourcesFake)
	af := filepath.ToSlash(filepath.Join(tmp, "announced.tsv"))
	var rows strings.Builder
	for _, n := range []string{"cloud-image", "apt-image", "apt-debs", "server-manifest", "root-zone"} {
		rows.WriteString(n + "\twhat\tsource\t1 MB\t2026-12-01\n")
	}
	if err := os.WriteFile(af, []byte(rows.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	node := filepath.ToSlash(filepath.Join(tmp, "node"))
	writeExec(t, node+"/packaging/install/node.sh", "#!/bin/sh\n")
	rel := filepath.ToSlash(filepath.Join(tmp, "rel"))
	build := func() bashRun {
		env := []string{"RELEASE_ANNOUNCED=" + af, "VMLAB_RELEASE_BIN=" + fake, "FAKE_SOURCES=xray\tfile\tannounced\tpinned"}
		return runBashFile(t, env, repoPath(t, "scripts", "vmlab", "lab-inputs.sh"), "build", "--out", rel, "--node-repo", node)
	}
	writeExec(t, rel+"/NODE_COMMIT", strings.Repeat("1", 40)+"\n") // an earlier build's
	if r := build(); r.code == 0 || !strings.Contains(r.stderr, "not a git checkout") {
		t.Errorf("a directory that is no checkout: exit %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Stat(rel + "/NODE_COMMIT"); err == nil {
		t.Error("the commit of an earlier build stayed in the release directory")
	}
	head, _, _ := runBash(t, `set -Eeuo pipefail
git init -q "$NODE"
git -C "$NODE" add -A
git -C "$NODE" -c user.email=lab@example.invalid -c user.name=lab -c commit.gpgsign=false commit -qm one
git -C "$NODE" rev-parse HEAD
`, "NODE="+node)
	lines := strings.Fields(head)
	want := lines[len(lines)-1]
	build()
	b, err := os.ReadFile(rel + "/NODE_COMMIT")
	if err != nil || strings.TrimSpace(string(b)) != want || !reCommit.MatchString(want) {
		t.Errorf("NODE_COMMIT is %q (%v), the checkout is at %q", b, err, want)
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
	// The os set needs the package list of the server image (9.1). Without one, with the list of something else, or with one to fetch that
	// the owner has not been told of, nothing starts. There is no default: a release must not quietly ship a set of one package.
	image := "RELEASE_APT_IMAGE=ubuntu:24.04" + digest
	short := filepath.ToSlash(filepath.Join(tmp, "container.manifest"))
	if err := os.WriteFile(short, []byte("systemd\t1\nbash\t1\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		env  []string
		code int
		want string
	}{
		"no list":                 {nil, 1, "needs the package list"},
		"a url and no hash":       {[]string{"RELEASE_OS_MANIFEST_URL=https://example.invalid/x.manifest"}, 1, "needs the package list"},
		"a list of no server":     {[]string{"RELEASE_OS_MANIFEST=" + short}, 1, "names no openssh-server"},
		"a fetch nobody was told": {[]string{"RELEASE_OS_MANIFEST_URL=https://example.invalid/x.manifest", "RELEASE_OS_MANIFEST_SHA256=" + strings.Repeat("a", 64)}, 70, "server-manifest"},
	} {
		env := append([]string{"RELEASE_ANNOUNCED=" + af, image, "RELEASE_OS_MANIFEST=", "RELEASE_OS_MANIFEST_URL=", "RELEASE_OS_MANIFEST_SHA256="}, c.env...)
		r := runBashFile(t, env, script, "gather", "--out", out)
		if r.code != c.code || !strings.Contains(r.stderr, c.want) {
			t.Errorf("%s: exit %d, stderr %q", name, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused gather made its output directory")
	}
}

// The two containers of a gather each have lists of their own, so each must start with the check of the archive's indexes. A stand-in
// docker keeps what gather sends on the standard input of every `docker run`.
//
// Mutations: send the first script, or release-os-debs.sh, without release-apt-index.sh (apt_index is not defined in the container);
// put a bare `apt-get update` back in either script (an unreachable archive is a warning again); send either script
// without the line of RELEASE_APT_MAX_AGE_DAYS (a deliberate old gather cannot be asked for); send the value on unjudged.
func TestReleaseDebsChecksTheIndexesInBothContainers(t *testing.T) {
	tmp := t.TempDir()
	bin, sent := filepath.Join(tmp, "bin"), filepath.Join(tmp, "sent")
	if err := os.MkdirAll(sent, 0o755); err != nil {
		t.Fatal(err)
	}
	writeExec(t, filepath.Join(bin, "docker"), `#!/bin/sh
[ "$1" = run ] || exit 0
cat >"$FAKE_SENT/$(ls "$FAKE_SENT" | wc -l | tr -d ' ').sh"
`)
	announced := filepath.ToSlash(filepath.Join(tmp, "announced.tsv"))
	writeExec(t, announced, "apt-image\tw\ts\t1 MB\t2026-12-01\napt-debs\tw\ts\t1 MB\t2026-12-01\n")
	manifest := filepath.ToSlash(filepath.Join(tmp, "server.manifest"))
	writeExec(t, manifest, "systemd\t1\nopenssh-server\t1\n")
	env := []string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "FAKE_SENT=" + filepath.ToSlash(sent),
		"RELEASE_ANNOUNCED=" + announced, "RELEASE_APT_IMAGE=ubuntu:24.04@sha256:" + strings.Repeat("a", 64), "RELEASE_OS_MANIFEST=" + manifest,
		"RELEASE_APT_MAX_AGE_DAYS=45"}
	r := runBashFile(t, env, repoPath(t, "scripts", "release-debs.sh"), "gather", "--out", filepath.ToSlash(filepath.Join(tmp, "out")))
	if r.code != 0 {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	scripts, err := filepath.Glob(filepath.Join(sent, "*.sh"))
	if err != nil || len(scripts) != 2 {
		t.Fatalf("gather started %v containers (%v), want 2", scripts, err)
	}
	update := regexp.MustCompile(`(?m)^[^#\n]*apt-get[^\n]* update\b.*$`)
	for i, name := range []string{"release-debs", "release-os-debs"} {
		b, err := os.ReadFile(scripts[i])
		if err != nil {
			t.Fatal(err)
		}
		text := strings.ReplaceAll(string(b), "\r\n", "\n")
		def, call := strings.Index(text, "\napt_index() {"), strings.Index(text, "\napt_index "+name+"\n")
		if def < 0 || call < def {
			t.Errorf("container %d does not define apt_index and then call it as %s", i, name)
		}
		if !strings.HasPrefix(text, "RELEASE_APT_MAX_AGE_DAYS=45\n") {
			t.Errorf("container %d is not told the age limit before anything else: %.80q", i, text)
		}
		if got := update.FindAllString(text, -1); len(got) != 1 || !strings.Contains(got[0], "--error-on=any") {
			t.Errorf("container %d fetches indexes with %q, want the one call of apt_index", i, got)
		}
	}
	// The value becomes a line of a script that runs as root, so anything but digits ends the gather before a container starts.
	bad := runBashFile(t, append(env, "RELEASE_APT_MAX_AGE_DAYS=1; id"), repoPath(t, "scripts", "release-debs.sh"), "gather", "--out",
		filepath.ToSlash(filepath.Join(tmp, "out2")))
	if scripts, err = filepath.Glob(filepath.Join(sent, "*.sh")); err != nil || len(scripts) != 2 || bad.code != 1 || !strings.Contains(bad.stderr, "RELEASE_APT_MAX_AGE_DAYS") {
		t.Errorf("a limit that is no number: %d containers in all, exit %d, stderr %q", len(scripts), bad.code, bad.stderr)
	}
}

// release-os-debs.sh chooses the os set inside the container; here apt and dpkg are stand-ins over a small archive. The set is every package
// of the list that was updated since 24.04 was released and what the bundles add, without the three Unbound packages; an update that needs a
// package not every server has is left out and named, because `os upgrade` installs no new package and apt would refuse the whole set over it.
//
// Mutations: take a list of names in place of the image's (systemd and libbar are missing); compare against the image's own version again
// (libfix, which a newer image already holds and an older server does not, is missing); read noble-updates as the release (the same);
// count every name of the image as present on every server (linux-image-virtual is carried, and an older server's upgrade fails over a
// kernel it lacks); hold a package that came after the release to the same rule (the new kernel's headers are left out); keep the Unbound
// packages; keep a package that needs a new one; leave the pass after one round (linux-virtual stays, though the package it needs was left
// out); refuse a virtual dependency the image provides (openssh-server is left out); end with 0 although a fix was left out and nobody
// named it.
func TestReleaseOSDebsIsEveryPackageUpdatedSinceTheRelease(t *testing.T) {
	tmp := t.TempDir()
	bin, archive, dir := filepath.Join(tmp, "bin"), filepath.Join(tmp, "archive"), filepath.Join(tmp, "out")
	control := func(path, pkg, version, extra string) {
		writeExec(t, path, "Package: "+pkg+"\nVersion: "+version+"\n"+extra)
	}
	// name, the version at the release of 24.04 ("" when it came later), the candidate today, the rest of the control file.
	for _, p := range [][4]string{
		{"systemd", "1", "2", "Depends: libc6 (>= 1)\n"},
		{"openssh-server", "1:1", "1:2", "Pre-Depends: libc6 (>= 1)\nDepends: libbar (>= 3), debconf (>= 9) | debconf-2.0, systemd:any\n"},
		{"libc6", "1", "1", ""},
		{"libfix", "1", "2", ""},
		{"tzdata", "2", "2", ""},
		{"libfoo", "1", "1", ""},
		{"libbar", "1", "3", ""},
		{"linux-virtual", "1", "2", "Depends: linux-image-virtual (= 2)\n"},
		{"linux-image-virtual", "1", "2", "Depends: linux-image-6.8.0-99-generic\n"},
		{"linux-image-6.8.0-99-generic", "", "9", ""},
		{"linux-headers-6.8.0-99-generic", "", "9", "Depends: linux-image-6.8.0-99-generic\n"},
		{"linux-headers-virtual", "1", "2", "Depends: systemd (>= 2)\n"},
		{"chrony", "3", "4", "Depends: systemd (>> 1)\n"},
		{"unbound", "1", "2", ""},
	} {
		control(filepath.Join(archive, p[0]), p[0], p[2], p[3])
		if p[1] != "" {
			writeExec(t, filepath.Join(archive, "release-"+p[0]), p[1])
		}
	}
	writeExec(t, filepath.Join(archive, "provides-debconf-2.0"), "libfoo 1\n")
	writeExec(t, filepath.Join(dir, "os-manifest.txt"), "systemd\t1\nopenssh-server\t1:1\nlibc6\t1\ntzdata\t2\nlibfoo\t1\nlibbar:amd64\t1\n"+
		"libfix\t2\nlinux-virtual\t2\nlinux-image-virtual\t2\nlinux-headers-virtual\t1\nlinux-image-6.8.0-99-generic\t9\n"+
		"linux-headers-6.8.0-99-generic\t9\nsnap:lxd\t5.0/stable\t1\n")
	control(filepath.Join(dir, "node-debs", "chrony.deb"), "chrony", "4", "")
	control(filepath.Join(dir, "node-debs", "unbound.deb"), "unbound", "2", "")
	// update: a fetch that could not reach the archive is a warning and exit 0 unless apt is told to count it (--error-on=any).
	writeExec(t, filepath.Join(bin, "apt-get"), `#!/bin/sh
case $1 in
update) case " $* " in *" --error-on=any "*) [ -z "${FAKE_UNREACHABLE:-}" ] || exit 100 ;; esac; exit 0 ;;
download) shift ;;
*) exit 9 ;;
esac
for a; do case $a in -* | APT::*) continue ;; esac; cp "$FAKE_ARCHIVE/${a%%=*}" "${a%%=*}_$(printf '%s' "${a#*=}" | sed 's/:/%3a/g')_amd64.deb"; done
`)
	// policy without a name lists what apt holds, less the pocket FAKE_MISSING names. madison names every pocket that holds a version:
	// the release pocket is the one that does not change.
	writeExec(t, filepath.Join(bin, "apt-cache"), `#!/bin/sh
cand() { sed -n 's/^Version: //p' "$FAKE_ARCHIVE/$1"; }
case $1 in
policy) shift
	if [ $# -eq 0 ]; then
		echo "Package files:"
		for s in noble noble-updates noble-security; do for c in main universe; do
			[ "$s/$c" != "${FAKE_MISSING:-}" ] || continue
			printf ' 500 http://archive.ubuntu.com/ubuntu %s/%s amd64 Packages\n     release v=24.04,o=Ubuntu,a=%s,n=noble,l=Ubuntu,c=%s,b=amd64\n     origin archive.ubuntu.com\n' "$s" "$c" "$s" "$c"
		done; done
		exit 0
	fi
	for n; do [ -f "$FAKE_ARCHIVE/$n" ] || continue; printf '%s:\n  Installed: (none)\n  Candidate: %s\n' "$n" "$(cand "$n")"; done ;;
madison) shift; for n; do [ -f "$FAKE_ARCHIVE/$n" ] || continue
	printf ' %s | %s | http://archive.ubuntu.com/ubuntu noble-updates/main amd64 Packages\n' "$n" "$(cand "$n")"
	[ ! -f "$FAKE_ARCHIVE/release-$n" ] || printf ' %s | %s | http://archive.ubuntu.com/ubuntu noble/main amd64 Packages\n' "$n" "$(cat "$FAKE_ARCHIVE/release-$n")"
	done ;;
showpkg) printf 'Package: %s\nReverse Provides: \n' "$2"; cat "$FAKE_ARCHIVE/provides-$2" 2>/dev/null || true ;;
esac
`)
	writeExec(t, filepath.Join(bin, "dpkg-deb"), "#!/bin/sh\nsed -n \"s/^$3: //p\" \"$2\"\n")
	writeExec(t, filepath.Join(bin, "dpkg"), `#!/bin/sh
[ "$1" = --compare-versions ] || exit 2
eq=0; gt=0
[ "$2" = "$4" ] && eq=1
[ $eq = 1 ] || [ "$(printf '%s\n%s\n' "$2" "$4" | sort -V | tail -n 1)" != "$2" ] || gt=1
case $3 in
gt | '>>') [ $gt = 1 ] ;; '>=') [ $gt = 1 ] || [ $eq = 1 ] ;; =) [ $eq = 1 ] ;; *) exit 2 ;;
esac
`)
	writeExec(t, filepath.Join(bin, "chown"), "#!/bin/sh\nexit 0\n")
	// The lists apt would keep, each pocket with the Date of its Release file. The release pocket is from 2024 and never changes.
	lists := filepath.Join(tmp, "lists")
	updates := filepath.Join(lists, "archive.ubuntu.com_ubuntu_dists_noble-updates_InRelease")
	security := filepath.Join(lists, "security.ubuntu.com_ubuntu_dists_noble-security_InRelease")
	made := func(path string, age time.Duration) {
		writeExec(t, path, "-----BEGIN PGP SIGNED MESSAGE-----\nHash: SHA512\n\nOrigin: Ubuntu\nDate: "+
			time.Now().Add(-age).UTC().Format("Mon, 02 Jan 2006 15:04:05 UTC")+"\n")
	}
	const day = 24 * time.Hour
	writeExec(t, filepath.Join(lists, "archive.ubuntu.com_ubuntu_dists_noble_InRelease"), "Date: Thu, 25 Apr 2024 15:10:33 UTC\n")
	made(updates, 0)
	made(security, 13*day)
	run := func(accepted string, env ...string) bashRun {
		return runBashFile(t, append([]string{"PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH"), "FAKE_ARCHIVE=" + filepath.ToSlash(archive),
			"APT_LISTS_DIR=" + filepath.ToSlash(lists), "RELEASE_APT_MAX_AGE_DAYS="}, env...),
			repoPath(t, "scripts", "release-os-debs.sh"), "1000", "1000", filepath.ToSlash(dir), accepted)
	}
	r := run("linux-virtual linux-image-virtual")
	if r.code != 0 {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	names := func(file string) string {
		b, err := os.ReadFile(filepath.Join(dir, "os-debs", file))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, l := range strings.Split(strings.TrimSpace(strings.ReplaceAll(string(b), "\r\n", "\n")), "\n") {
			out = append(out, strings.SplitN(l, " ", 2)[0])
		}
		sort.Strings(out)
		return strings.Join(out, " ")
	}
	want := "chrony libbar libfix linux-headers-6.8.0-99-generic linux-headers-virtual linux-image-6.8.0-99-generic openssh-server systemd"
	if got := names("packages.txt"); got != want {
		t.Errorf("the set is %q, want %q\n%s", got, want, r.stderr)
	}
	if got, want := names("held.txt"), "linux-image-virtual linux-virtual"; got != want {
		t.Errorf("left out %q, want %q\n%s", got, want, r.stderr)
	}
	debs, err := filepath.Glob(filepath.Join(dir, "os-debs", "*.deb"))
	if err != nil || len(debs) != 8 {
		t.Errorf("os-debs holds %v (%v)", debs, err)
	}
	// An epoch is in the name apt gives the file, and a node refuses a set with %3a in a name.
	for _, d := range debs {
		if strings.Contains(filepath.Base(d), "%") {
			t.Errorf("a file name a node refuses: %s", filepath.Base(d))
		}
	}
	if !strings.Contains(r.stderr, "linux-image-virtual 2 needs linux-image-6.8.0-99-generic") {
		t.Errorf("the run does not say what it left out: %q", r.stderr)
	}
	// Without a name for each, the gather fails and says which; the maintainer cannot miss a fix that will not travel.
	if r := run("linux-virtual"); r.code != 1 || !strings.Contains(r.stderr, `RELEASE_OS_HELD_ACCEPTED="linux-image-virtual"`) {
		t.Errorf("one of two named: exit %d, stderr %q", r.code, r.stderr)
	}
	if r := run("all"); r.code != 0 {
		t.Errorf("all: exit %d, stderr %q", r.code, r.stderr)
	}
	// An index that was not fetched, or that apt does not hold, ends the gather before it chooses anything: the candidates would be
	// older versions, and the set would be signed without the fixes (p6-ops 9.1).
	// Mutations: drop --error-on=any (an unreachable archive passes); drop the look at apt-cache policy, or one suite or component of
	// it (that pocket's absence passes).
	if err := os.RemoveAll(filepath.Join(dir, "os-debs")); err != nil {
		t.Fatal(err)
	}
	if r := run("all", "FAKE_UNREACHABLE=1"); r.code != 1 || !strings.Contains(r.stderr, "release-os-debs: an index of the archive was not fetched") {
		t.Errorf("an archive that cannot be reached: exit %d, stderr %q", r.code, r.stderr)
	}
	for _, pocket := range []string{"noble/main", "noble/universe", "noble-updates/main", "noble-updates/universe", "noble-security/main", "noble-security/universe"} {
		if r := run("all", "FAKE_MISSING="+pocket); r.code != 1 || !strings.Contains(r.stderr, "apt holds no index of: "+pocket+"\n") {
			t.Errorf("without %s: exit %d, stderr %q", pocket, r.code, r.stderr)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "os-debs")); err == nil {
		t.Error("a refused gather made an os set")
	}
	// An index that arrived, validly signed, but is old: someone on the path answered with one saved earlier, and the set would lack
	// every fix published since. Each of the two pockets that are still published is judged, a pocket with no Release file to date is
	// refused, and a deliberate old gather names its own limit.
	// Mutations: drop the age check, or one of the two suites from it; let a suite with no file, or a file with no Date, pass; read no
	// RELEASE_APT_MAX_AGE_DAYS; drop from the message the second look, the exact number of days or "that one run", so that the
	// way past the check is any large number, left set.
	for suite, path := range map[string]string{"noble-updates": updates, "noble-security": security} {
		made(path, 16*day)
		want := "release-os-debs: the index of " + suite + " is dated "
		if r := run("all"); r.code != 1 || !strings.Contains(r.stderr, want) || !strings.Contains(r.stderr, "more than 14 days ago") {
			t.Errorf("an old %s: exit %d, stderr %q", suite, r.code, r.stderr)
		} else if !strings.Contains(r.stderr, "over another network path") || !strings.Contains(r.stderr, "RELEASE_APT_MAX_AGE_DAYS=16, for that one run") {
			t.Errorf("an old %s: the refusal does not say how to go past it safely: %q", suite, r.stderr)
		}
		if r := run("all", "RELEASE_APT_MAX_AGE_DAYS=30"); r.code != 0 {
			t.Errorf("an old %s within the named limit: exit %d, stderr %q", suite, r.code, r.stderr)
		}
		writeExec(t, path, "Origin: Ubuntu\n")
		if r := run("all"); r.code != 1 || !strings.Contains(r.stderr, "the index of "+suite+" names no date that reads") {
			t.Errorf("a %s with no date: exit %d, stderr %q", suite, r.code, r.stderr)
		}
		if err := os.Remove(path); err != nil {
			t.Fatal(err)
		}
		if r := run("all"); r.code != 1 || !strings.Contains(r.stderr, "apt keeps no Release file of "+suite+",") {
			t.Errorf("no file of %s: exit %d, stderr %q", suite, r.code, r.stderr)
		}
		made(path, 0)
	}
	if r := run("all", "RELEASE_APT_MAX_AGE_DAYS=two weeks"); r.code != 1 || !strings.Contains(r.stderr, "RELEASE_APT_MAX_AGE_DAYS is a number of days") {
		t.Errorf("a limit that is no number: exit %d, stderr %q", r.code, r.stderr)
	}
}

// `ctrlz-release fetch` answers with a path of its cache, which is named by the SHA-256 and has no extension. The release builder and
// host-debs.sh both read debs/*.deb, so the four Docker packages copied under the cache's name were in no release.
//
// Mutation: copy each fetched file under its own name again.
func TestReleaseDebsDockerPackagesEndInDeb(t *testing.T) {
	tmp := t.TempDir()
	out, cache := filepath.ToSlash(filepath.Join(tmp, "out")), filepath.ToSlash(filepath.Join(tmp, "cache"))
	bin := filepath.ToSlash(filepath.Join(tmp, "ctrlz-release"))
	names := []string{"docker-ce", "docker-ce-cli", "containerd-io", "docker-compose-plugin"}
	// The stand-in: `sources` lists the four inputs as told and pinned, `fetch ... NAME` writes a file named like a hash and prints it.
	writeExec(t, bin, `#!/bin/sh
case $1 in
sources) for n in docker-ce docker-ce-cli containerd-io docker-compose-plugin; do printf '%s\tfile\tannounced\tpinned\n' "$n"; done ;;
fetch) for a; do n=$a; done; cache=$5; printf '%s' "$n" >"$cache/sha256-of-$n"; echo "$cache/sha256-of-$n" ;;
esac
`)
	r := runBashFile(t, nil, repoPath(t, "scripts", "release-debs.sh"), "docker", "--out", out, "--release-bin", bin, "--sources", "x.yaml", "--cache", cache)
	if r.code != 0 {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	debs, err := filepath.Glob(filepath.Join(out, "*.deb"))
	if err != nil || len(debs) != len(names) {
		t.Fatalf("*.deb of the output: %v (%v)", debs, err)
	}
	for _, n := range names {
		b, err := os.ReadFile(filepath.Join(out, n+".deb"))
		if err != nil || string(b) != n {
			t.Errorf("%s.deb holds %q (%v)", n, b, err)
		}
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
  ctrlz-root)
    case $1 in
      keygen) out=$(opt out "$@"); echo k >"$out"; echo p >"$out.pub" ;;
      init) d=$(opt out-dir "$@"); mkdir -p "$d"; for i in 1 2 3; do echo k >"$d/root-$i.key"; done; echo '{}' >"$d/root.json" ;;
      rotate) echo r >"$(opt out "$@")" ;;
      sign-manifest) echo s >"$(opt out "$@")" ;;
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
          panel) b=$(opt bundles "$@"); h=$(opt highest "$@"); d=$(opt out "$@"); mkdir -p "$d"; echo '{}' >"$d.manifest.unsigned.json"
               # The second panel of a build names a --highest; its tree is kept beside the first.
               if [ -n "$h" ]; then ls "$b" >"$FAKE_TREE.next"; else ls "$b" >"$FAKE_TREE"; fi
               echo "9 files, version $(next_version "${h:-0}"), unsigned manifest $d.manifest.unsigned.json" ;;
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

// buildLabRelease runs lab-release.sh build over the fake tools and returns what it did; extra is added to the environment
// and args to the command line.
func buildLabRelease(t *testing.T, extra []string, args ...string) (labRelease, bashRun) {
	t.Helper()
	tmp := t.TempDir()
	l := labRelease{
		rel:    filepath.ToSlash(filepath.Join(tmp, "rel")),
		inputs: filepath.ToSlash(filepath.Join(tmp, "inputs")),
		log:    filepath.ToSlash(filepath.Join(tmp, "calls.log")),
		tree:   filepath.ToSlash(filepath.Join(tmp, "tree.txt")),
	}
	for _, n := range []string{"tools/ctrlz-release", "tools/mkreserved", "release-set/ctrlz-root"} {
		writeExec(t, l.rel+"/"+n, fakeTool)
	}
	writeExec(t, l.rel+"/release-set/ctrlz-root.sha256", "stand-in\n")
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
	mk([]string{"images", "images-next", "debs", "kinds/filters", "kinds/services", "kinds/geoip", "kinds/unbound", "kinds/os_debs", "kinds/os-bad", "kinds/os-cut",
		"kinds/unbound-new", "kinds/unbound-bad", "prebuilt/node", "prebuilt/node-next", "prebuilt/node-up", "prebuilt/xray", "prebuilt/xray-next",
		"firstcat/held", "firstcat/first", "firstcat/second", "firstcat/buildfail"},
		map[string]string{"firstcat/probe-service": "made-probe\n",
			"release-info.json": "{}", "THIRD_PARTY_NOTICES": "x", "dnsroot/root.zone": "z", "dnsroot/dns-root-data.deb": "d",
			"prebuilt/node.version": "202612171200\n", "prebuilt/node-next.version": "202612171201\n",
			"prebuilt/xray.version": "202612171200\n", "prebuilt/xray-next.version": "202612171201\n",
			"prebuilt/node.manifest.unsigned.json": "{}", "prebuilt/node-next.manifest.unsigned.json": "{}",
			"prebuilt/xray.manifest.unsigned.json": "{}", "prebuilt/xray-next.manifest.unsigned.json": "{}",
			"release-info-next.json": `{"release": "0.1.2"}`, "prebuilt/node-up.version": "202612171202\n", "prebuilt/node-up.manifest.unsigned.json": "{}",
		})
	r := runBashFile(t, append([]string{"FAKE_LOG=" + l.log, "FAKE_TREE=" + l.tree, "VMLAB_INPUTS=" + l.inputs, "TMPDIR=" + tmp}, extra...),
		repoPath(t, "scripts", "vmlab", "lab-release.sh"), append([]string{"build", "--out", l.rel, "--host-pubs", pubs}, args...)...)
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

// The install imports the first geoip and dnsroot bundles, and the panel then publishes its own copy of each at the next
// number (p6-ops 4.3). A second file of that number is version_conflict, so the import step's files must be further up.
func TestLabReleaseLeavesTheNumberThePanelPublishesFree(t *testing.T) {
	l := newLabRelease(t)
	tree, err := os.ReadFile(l.tree)
	if err != nil {
		t.Fatal(err)
	}
	version := func(names []string, kind string) uint64 {
		for _, n := range names {
			if rest, ok := strings.CutPrefix(n, kind+"-"); ok {
				if v, err := strconv.ParseUint(strings.TrimSuffix(rest, ".ctrlz"), 10, 64); err == nil {
					return v
				}
			}
		}
		t.Fatalf("no %s bundle among %v", kind, names)
		return 0
	}
	for _, k := range []string{"geoip", "dnsroot"} {
		first, second := version(strings.Fields(string(tree)), k), version(l.names(t, l.rel+"/bundles"), k)
		if second < first+2 {
			t.Errorf("%s: the second bundle is %d and the first %d; the panel's own copy takes %d", k, second, first, first+1)
		}
	}
}

// The release the upgrade step goes to. Mutations caught: a second release with the first one's name, images or node bundle (the
// upgrade would be "in use already", or would have no node to raise), one not above the first, and one whose floor closes the way back.
func TestLabReleaseMakesTheSecondReleaseForTheUpgradeStep(t *testing.T) {
	l := newLabRelease(t)
	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimSpace(string(b))
	}
	first, next := strings.Fields(read(l.tree)), strings.Fields(read(l.tree+".next"))
	if len(next) != 6 {
		t.Fatalf("the tree of release 2 holds %v", next)
	}
	node := 0
	for _, n := range next {
		switch {
		case n == "node-202612171202.ctrlz":
			node++
		case !slices.Contains(first, n):
			t.Errorf("release 2 holds %s, which is neither the new node bundle nor a bundle of release 1", n)
		}
	}
	if node != 1 {
		t.Errorf("release 2 does not carry the new node bundle: %v", next)
	}
	var built string
	for _, line := range strings.Split(read(l.log), "\n") {
		if strings.HasPrefix(line, "ctrlz-release build panel ") && strings.Contains(line, "release-info-next.json") {
			built = line
		}
	}
	for _, want := range []string{"/images-next ", "--highest 202612170000", "--min-version 202612170000"} {
		if !strings.Contains(built, want) {
			t.Errorf("release 2 was built with %q, without %q", built, want)
		}
	}
	if v, n := read(l.rel+"/VERSION.next"), read(l.rel+"/NODE.next"); v != "0.1.2" || n != "202612171202" {
		t.Errorf("VERSION.next %q and NODE.next %q", v, n)
	}
	read(l.rel + "/panel-next.ctrlz")
}

// Catches: a check that passes a release directory with a missing piece, so that four machines boot before the lab says so.
func TestLabReleaseCheckNamesTheMissingPiece(t *testing.T) {
	l := newLabRelease(t)
	for _, f := range []string{"ctrlz-host", "l13tool", "ctrlz-probe", "faulttool"} {
		writeExec(t, l.rel+"/"+f, "x")
	}
	writeExec(t, l.rel+"/NODE_COMMIT", strings.Repeat("9c", 20)+"\n")
	check := func() bashRun {
		return runBashFile(t, []string{"VMLAB_INPUTS=" + l.inputs}, repoPath(t, "scripts", "vmlab", "lab-release.sh"), "check", "--out", l.rel)
	}
	if r := check(); r.code != 0 {
		t.Fatalf("a complete directory: exit %d, stderr %q", r.code, r.stderr)
	}
	// A commit that is not 40 hex digits is as good as none: the judge would refuse the run hours later.
	writeExec(t, l.rel+"/NODE_COMMIT", "9c9c9c9c9c9c\n")
	if r := check(); r.code != 70 || !strings.Contains(r.stderr, "NODE_COMMIT") {
		t.Errorf("a short NODE_COMMIT: exit %d, stderr %q", r.code, r.stderr)
	}
	writeExec(t, l.rel+"/NODE_COMMIT", strings.Repeat("9c", 20)+"\n")
	for _, gone := range []string{l.rel + "/l13tool", l.rel + "/faulttool", l.rel + "/NODE_COMMIT", l.rel + "/release-set/ctrlz-root",
		l.rel + "/release-set/ctrlz-root.sha256", l.inputs + "/prebuilt/node-up.version"} {
		b, err := os.ReadFile(gone)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.Remove(gone); err != nil {
			t.Fatal(err)
		}
		if r := check(); r.code != 70 || !strings.Contains(r.stderr, filepath.Base(gone)) {
			t.Errorf("without %s: exit %d, stderr %q", filepath.Base(gone), r.code, r.stderr)
		}
		writeExec(t, gone, string(b))
	}
	// The two sets of the scenario osupgrade and the bases of the scenario firstcat are directories of lab-inputs.sh like the rest.
	for _, dir := range []string{"kinds/os-bad", "kinds/os-cut", "firstcat/held", "firstcat/first", "firstcat/second", "firstcat/buildfail"} {
		if err := os.Rename(l.inputs+"/"+dir, l.inputs+"/gone"); err != nil {
			t.Fatal(err)
		}
		if r := check(); r.code != 70 || !strings.Contains(r.stderr, dir) {
			t.Errorf("without %s: exit %d, stderr %q", dir, r.code, r.stderr)
		}
		if err := os.Rename(l.inputs+"/gone", l.inputs+"/"+dir); err != nil {
			t.Fatal(err)
		}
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
	for _, want := range []string{"unbound-new.ctrlz", "unbound-bad.ctrlz", "os-bad.ctrlz", "os-cut.ctrlz", "reserved-certs.ctrlz", "reserved-images.ctrlz"} {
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
// unbound-bad above unbound-new, which is what the rollback step needs; os-bad is above the os_debs bundle and os-cut above os-bad,
// which is what a node that took one needs to take the next (mutation: build two of them from 0).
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
	osHighest := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		for _, kind := range []string{"os_debs", "os-bad", "os-cut"} {
			if m := hi.FindStringSubmatch(line); m != nil && strings.Contains(line, "build dir --kind os_debs ") && strings.Contains(line, "kinds/"+kind+" ") {
				osHighest[kind] = m[1]
			}
		}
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
	// The fake numbers a build one above its --highest, and 202612170000 for none.
	if want := map[string]string{"os_debs": "0", "os-bad": "202612170000", "os-cut": "202612170001"}; !maps.Equal(osHighest, want) {
		t.Errorf("the os sets were built above %v, want %v", osHighest, want)
	}
	// The scenario types these numbers into `upgrade os` (mutation: write no such file, or swap two numbers in it).
	got, err := os.ReadFile(l.rel + "/bundles/os-versions.tsv")
	if err != nil {
		t.Fatal(err)
	}
	if want := "good\t202612170000\nbad\t202612170001\ncut\t202612170002\n"; string(got) != want {
		t.Errorf("os-versions.tsv is %q, want %q", got, want)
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

// The runner of the lab has a Docker socket, which is one of the marks by which the root program takes a machine for the panel
// server and refuses to hold root keys. The lab means it, so every root command it runs there says so; the stand-in of the tests
// above has no such guard, which is how two calls went out without the option and stopped the first machine run at its first
// install. lab-root.sh runs on both machines, so each of its commands hands on what it was given. The root program is the
// release set's: a command through the main binary `ctrlz` would test a program no owner has on the offline machine.
func TestEveryRootCommandOfTheLabSaysItIsOnline(t *testing.T) {
	scripts, err := filepath.Glob(filepath.Join("..", "..", "scripts", "vmlab", "*.sh"))
	if err != nil || len(scripts) == 0 {
		t.Fatalf("no lab script was found: %v", err)
	}
	onRunner := regexp.MustCompile(`(release-set/ctrlz-root"|"\$ROOTTOOL") (keygen|init|rotate|sign-manifest) |bash "\$HERE/lab-root\.sh" `)
	inCeremony := regexp.MustCompile(`^\s*"\$tool" (keygen|init|rotate|sign-manifest) `)
	mainBinary := regexp.MustCompile(`ctrlz"? root (keygen|init|rotate|sign-manifest) --`)
	runner, ceremony := 0, 0
	for _, path := range scripts {
		b, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		name := filepath.Base(path)
		for _, line := range strings.Split(strings.ReplaceAll(string(b), "\\\n", " "), "\n") {
			if mainBinary.MatchString(line) {
				t.Errorf("%s: a root command of the main binary, not of ctrlz-root: %s", name, strings.TrimSpace(line))
			}
			if onRunner.MatchString(line) {
				runner++
				if !strings.Contains(line, " --i-understand-online") {
					t.Errorf("%s: a root command of the runner without --i-understand-online: %s", name, strings.TrimSpace(line))
				}
			}
			if name == "lab-root.sh" && inCeremony.MatchString(line) {
				ceremony++
				if !strings.Contains(line, ` "$@"`) {
					t.Errorf("%s: a command that drops the option it was given: %s", name, strings.TrimSpace(line))
				}
			}
		}
	}
	if runner != 4 || ceremony != 5 {
		t.Errorf("%d root commands of the runner and %d of the ceremony were found, want 4 and 5: the pattern no longer reads them", runner, ceremony)
	}
}

// Given --root-dir, the release is signed with the root that was made elsewhere and no second root is made: a build that made
// its own would install a root the offline machine never saw, and the lab would pass with the ceremony unused. Mutations
// caught: --root-dir ignored, and root.json or a signing key taken from the work directory.
func TestLabReleaseTakesTheRootOfTheOfflineMachine(t *testing.T) {
	keys := filepath.ToSlash(t.TempDir())
	for _, n := range []string{"root.json", "root-2.json", "root-nohostkey.json", "root-1.key", "root-2.key", "catalog_offline.key"} {
		writeExec(t, keys+"/"+n, "offline "+n+"\n")
	}
	l, r := buildLabRelease(t, nil, "--root-dir", keys)
	if r.code != 0 {
		t.Fatalf("lab-release.sh build --root-dir: exit %d\n%s", r.code, r.stderr)
	}
	for _, n := range []string{"root.json", "root-2.json", "root-nohostkey.json"} {
		if got := mustRead(t, l.rel+"/"+n); got != "offline "+n+"\n" {
			t.Errorf("REL/%s holds %q, not the offline machine's", n, got)
		}
	}
	sum := sha256.Sum256([]byte("offline root.json\n"))
	if got := strings.TrimSpace(mustRead(t, l.rel+"/ROOTHASH")); got != hex.EncodeToString(sum[:]) {
		t.Errorf("ROOTHASH %q is not of the offline root.json", got)
	}
	signed, others := 0, 0
	for _, line := range strings.Split(mustRead(t, l.log), "\n") {
		if !strings.HasPrefix(line, "ctrlz-root ") {
			continue
		}
		// The one other root of a build is the throwaway one behind the wrong-key file of firstcat (firstcat_bundles): it
		// signs that file and nothing of the release.
		if strings.Contains(line, "/other-root/") || strings.Contains(line, "/other-root ") {
			if strings.HasPrefix(line, "ctrlz-root sign-manifest ") {
				others++
			}
			continue
		}
		if !strings.HasPrefix(line, "ctrlz-root sign-manifest ") {
			t.Errorf("a root was made although one was given: %s", line)
			continue
		}
		signed++
		f := strings.Fields(line)
		for i := range f[:len(f)-1] {
			if f[i] == "--key" && !strings.HasPrefix(f[i+1], keys+"/") {
				t.Errorf("signed with a key of another directory: %s", line)
			}
		}
	}
	if signed == 0 || others != 1 {
		t.Errorf("%d files signed with the offline root and %d with another, want some and 1", signed, others)
	}
}

// The six files of the scenario firstcat. The four bases are bundles of the base alone, numbered upwards in the order held, first,
// second, buildfail. The wrong-key file is `first` signed and checked against a second root with that root's catalogue key, and
// the expired one is made by the lab's maker from a build of `first`; both are numbered above the four.
//
// Mutations that fail it: a base built without --base-only, which `build dir` refuses ("holds no source"); two bases built from
// one --highest, so that a panel takes the second as a version conflict; the wrong-key file signed with the release's key; a
// firstcat file left in the directory of a run before.
func TestLabReleaseMakesTheSixFilesOfTheFirstCatalogueScenario(t *testing.T) {
	l := newLabRelease(t)
	want := []string{"buildfail.ctrlz", "catalog-keyid", "expired.ctrlz", "first.ctrlz", "held.ctrlz", "probe-service", "second.ctrlz", "wrong-key.ctrlz"}
	if got := l.names(t, l.rel+"/firstcat"); !slices.Equal(got, want) {
		t.Fatalf("REL/firstcat holds %v, want %v", got, want)
	}
	highest := map[string][]string{}
	var baseOnly, otherSigns []string
	from := regexp.MustCompile(`build dir --kind services --from \S+/firstcat/(\w+) .*--highest (\d+)`)
	var expire, keyid string
	for _, line := range strings.Split(mustRead(t, l.log), "\n") {
		if m := from.FindStringSubmatch(line); m != nil {
			highest[m[1]] = append(highest[m[1]], m[2])
			if !strings.HasSuffix(line, " --base-only") {
				t.Errorf("a base of firstcat built without --base-only: %s", line)
			}
		} else if strings.Contains(line, "--base-only") {
			baseOnly = append(baseOnly, line)
		}
		if strings.HasPrefix(line, "ctrlz-root sign-manifest ") && strings.Contains(line, "/other-root/") {
			otherSigns = append(otherSigns, line)
		}
		if strings.HasPrefix(line, "mkreserved --expire ") {
			expire = line
		}
		if strings.HasPrefix(line, "mkreserved --keyid ") {
			keyid = line
		}
	}
	// The fake numbers a build one above its --highest, and 202612170000 for none.
	wantHighest := map[string][]string{"held": {"0"}, "first": {"202612170000", "202612170003", "202612170004"},
		"second": {"202612170001"}, "buildfail": {"202612170002"}}
	if !maps.EqualFunc(highest, wantHighest, slices.Equal[[]string]) {
		t.Errorf("the bases were built above %v, want %v", highest, wantHighest)
	}
	if len(baseOnly) != 0 {
		t.Errorf("--base-only on another bundle: %v", baseOnly)
	}
	if len(otherSigns) != 1 || !strings.Contains(otherSigns[0], "other-root/catalog_offline.key") || !strings.Contains(otherSigns[0], "other-root/root.json") ||
		strings.Count(otherSigns[0], "--key ") != 1 {
		t.Errorf("the second root signed %v", otherSigns)
	}
	if !strings.Contains(expire, "/expired-services ") || !strings.Contains(expire, "catalog_offline.key") || strings.Contains(expire, "other-root") {
		t.Errorf("the expired file was made by %q", expire)
	}
	// The id of the key that signs the night's file, from its public half: not of the second root, and no private file.
	if !strings.Contains(keyid, "/catalog_offline.key.pub ") || strings.Contains(keyid, "other-root") || !strings.HasSuffix(keyid, "/firstcat/catalog-keyid") {
		t.Errorf("the key id was read by %q", keyid)
	}
}

// offlineStep runs make_root_offline with a directory in the place of the client machine: the helpers that reach a VM are
// replaced, unshare and setpriv (which need root) only note that they were asked, and ctrlz-root is the stand-in. lab-root.sh
// is the real one, so a file the step does not carry over, or copies back under another name, stops it here. sum is what
// ctrlz-root.sha256 is made of: the stand-in itself, or something else.
const offlineStep = `set -Eeuo pipefail
. "$LABDIR/lib.sh"
. "$LABDIR/steps.sh"
HERE=$LABDIR REL=$WORK/rel RD=$WORK/client
export FAKE_LOG=$WORK/calls.log
mkdir -p "$REL/release-set" "$WORK/keys-pub" "$RD"
printf '%s' "$FAKE_TOOL" >"$REL/release-set/ctrlz-root"
( cd "$REL/release-set" && { [ "$SUM" = tool ] && sha256sum ctrlz-root || printf 'other' | sha256sum | sed 's/-$/ctrlz-root/'; } >ctrlz-root.sha256 )
echo policy >"$WORK/keys-pub/policy_key_pub"
echo catalog >"$WORK/keys-pub/catalog_key_pub"
vm() { shift; bash -c "$*"; }
vm_put() { echo "put ${3#"$RD"/}" >>"$FAKE_LOG"; cp "$2" "$3"; }
vm_get() { cp "$2" "$3"; }
unshare() { echo "unshare $1" >>"$FAKE_LOG"; shift; "$@"; }
setpriv() { echo "setpriv $1 $2" >>"$FAKE_LOG"; while [ "$1" != -- ]; do shift; done; shift; "$@"; }
vms() { shift; { declare -f unshare setpriv; cat; } | bash -s -- "$@"; }
set +e
( set -e; make_root_offline "$WORK/root-offline" )
echo "step=$?"
`

// The ceremony runs on the client machine, with the release's ctrlz-root checked against its .sha256, with no network and as
// the lab user, and with no --i-understand-online: the program itself then says that this machine may hold the keys. Only
// what the runner needs comes back and the client keeps nothing. Mutations caught: the check of the sum dropped, the network
// namespace dropped, the option added, root-3.key carried to the runner, and the folder left on the client.
func TestScriptMakesTheRootOnTheOfflineMachine(t *testing.T) {
	out, work, _ := runBash(t, offlineStep, "FAKE_TOOL="+fakeTool, "SUM=tool")
	if !strings.Contains(out, "step=0") {
		t.Fatalf("make_root_offline failed:\n%s", out)
	}
	log := mustRead(t, work+"/calls.log")
	for _, want := range []string{
		"put offline/ctrlz-root\n", "put offline/ctrlz-root.sha256\n", "put offline/lab-root.sh\n", "put offline/pubs/policy_key_pub\n",
		"put offline/pubs/catalog_key_pub\n", "unshare --net\n", "setpriv --reuid=ubuntu --regid=ubuntu\n", "ctrlz-root init ",
	} {
		if !strings.Contains(log, want) {
			t.Errorf("the log lacks %q:\n%s", want, log)
		}
	}
	if strings.Contains(log, "--i-understand-online") {
		t.Errorf("the offline machine was told it is online:\n%s", log)
	}
	if strings.Index(log, "unshare --net") > strings.Index(log, "ctrlz-root ") {
		t.Errorf("a root command ran before the network was taken away:\n%s", log)
	}
	es, err := os.ReadDir(work + "/root-offline")
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range es {
		got = append(got, e.Name())
	}
	sort.Strings(got)
	want := []string{"catalog_offline.key", "catalog_offline.key.pub", "root-1.key", "root-2.json", "root-2.key", "root-nohostkey.json", "root.json"}
	if !slices.Equal(got, want) {
		t.Errorf("the runner got %v, want %v", got, want)
	}
	if _, err := os.Stat(work + "/client/offline"); !os.IsNotExist(err) {
		t.Errorf("the client machine keeps the ceremony's folder (%v)", err)
	}
}

// A ctrlz-root that does not match its .sha256 is not run.
func TestScriptRunsNoRootProgramThatFailsItsSum(t *testing.T) {
	out, work, _ := runBash(t, offlineStep, "FAKE_TOOL="+fakeTool, "SUM=other")
	if strings.Contains(out, "step=0") {
		t.Errorf("the step passed with a wrong sum:\n%s", out)
	}
	log := mustRead(t, work+"/calls.log")
	if strings.Contains(log, "ctrlz-root init") || strings.Contains(log, "ctrlz-root keygen") {
		t.Errorf("the program was run although its sum is wrong:\n%s", log)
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

// Docker's archive for Ubuntu names every package of a distribution with that distribution in the version. The name of containerd.io
// lacked it and answered 404, which no test saw, because no test downloads: the pin step would have been the first to find out.
//
// Mutation: drop the suffix from any of the URLs.
func TestSourcesNameDockerPackagesAsTheArchiveDoes(t *testing.T) {
	b, err := os.ReadFile(filepath.FromSlash(repoPath(t, "tools", "release", "sources.yaml")))
	if err != nil {
		t.Fatal(err)
	}
	urls := regexp.MustCompile(`https://download\.docker\.com/linux/ubuntu/dists/noble/\S+\.deb`).FindAllString(string(b), -1)
	if len(urls) != 4 {
		t.Fatalf("sources.yaml names %d packages of Docker's archive, want 4: %v", len(urls), urls)
	}
	for _, u := range urls {
		if !strings.HasSuffix(u, "~ubuntu.24.04~noble_amd64.deb") {
			t.Errorf("the archive has no file named like %s", u)
		}
	}
}

// A run that asks for the real dashboards without having them stops before anything is downloaded, and the record of an earlier
// build's web images does not stay. lab-inputs builds neither of them.
//
// Mutation: the check of the images after the downloads, one image asked for and not the other, a word that is neither taken as
// the placeholder, or WEB kept.
func TestLabInputsAsksForTheDashboardsBeforeAnything(t *testing.T) {
	tmp := t.TempDir()
	fake := filepath.ToSlash(filepath.Join(tmp, "ctrlz-release"))
	writeExec(t, fake, sourcesFake)
	af := filepath.ToSlash(filepath.Join(tmp, "announced.tsv"))
	var rows strings.Builder
	for _, n := range []string{"cloud-image", "apt-image", "apt-debs", "server-manifest", "root-zone"} {
		rows.WriteString(n + "\twhat\tsource\t1 MB\t2026-12-01\n")
	}
	if err := os.WriteFile(af, []byte(rows.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	node := filepath.ToSlash(filepath.Join(tmp, "node"))
	writeExec(t, node+"/packaging/install/node.sh", "#!/bin/sh\n")
	runBash(t, `set -Eeuo pipefail
git init -q "$NODE"
git -C "$NODE" add -A
git -C "$NODE" -c user.email=lab@example.invalid -c user.name=lab -c commit.gpgsign=false commit -qm one
`, "NODE="+node)
	bin := filepath.ToSlash(filepath.Join(tmp, "bin"))
	// Only the images of FAKE_HAVE are on the fake machine.
	writeExec(t, bin+"/docker", "#!/bin/sh\necho \"$*\" >>\"$FAKE_ASKED\"\ncase \" $FAKE_HAVE \" in *\" $3 \"*) exit 0 ;; esac\nexit 1\n")
	rel := filepath.ToSlash(filepath.Join(tmp, "rel"))
	needs := "VMLAB_WEB=real needs ctrlz/web-panel:lab and ctrlz/web-admin:lab on this machine (scripts/vmlab/web-images.sh)"
	for name, tc := range map[string]struct {
		web, tag, have, want string
		asked                []string
	}{
		"no tag":         {"real", "", "", "VMLAB_WEB=real needs VMLAB_WEB_TAG", nil},
		"a tag of two":   {"real", "a b", "", "VMLAB_WEB=real needs VMLAB_WEB_TAG", nil},
		"no panel image": {"real", "lab", "ctrlz/web-admin:lab", needs, []string{"image inspect ctrlz/web-panel:lab"}},
		"no admin image": {"real", "lab", "ctrlz/web-panel:lab", needs, []string{"image inspect ctrlz/web-panel:lab", "image inspect ctrlz/web-admin:lab"}},
		"a wrong word":   {"Real", "lab", "", "not placeholder or real", nil},
	} {
		asked := filepath.ToSlash(filepath.Join(tmp, "asked "+name))
		writeExec(t, rel+"/WEB", "real\n")
		r := runBashFile(t, []string{"RELEASE_ANNOUNCED=" + af, "VMLAB_RELEASE_BIN=" + fake, "FAKE_SOURCES=xray\tfile\tannounced\tpinned",
			"VMLAB_WEB=" + tc.web, "VMLAB_WEB_TAG=" + tc.tag, "FAKE_ASKED=" + asked, "FAKE_HAVE=" + tc.have, "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")},
			repoPath(t, "scripts", "vmlab", "lab-inputs.sh"), "build", "--out", rel, "--node-repo", node)
		if r.code == 0 || !strings.Contains(r.stderr, tc.want) {
			t.Errorf("%s: exit %d, stderr %q, want %q", name, r.code, r.stderr, tc.want)
		}
		if _, err := os.Stat(rel + "/WEB"); err == nil {
			t.Errorf("%s: the web record of an earlier build stayed", name)
		}
		if strings.Contains(r.stderr, "Node tools from") {
			t.Errorf("%s: the build started before the dashboards were asked for", name)
		}
		b, _ := os.ReadFile(asked)
		var got []string
		for _, l := range strings.Split(strings.TrimSpace(string(b)), "\n") {
			if l != "" {
				got = append(got, l)
			}
		}
		if !slices.Equal(got, tc.asked) {
			t.Errorf("%s: docker was asked %q, want %q", name, got, tc.asked)
		}
	}
	// With both images the release takes them as they are, under its own version.
	text := readScript(t, "lab-inputs.sh")
	if !strings.Contains(text, `for app in panel admin; do docker tag "ctrlz/web-$app:$VMLAB_WEB_TAG" "ctrlz/web-$app:$version"; done`) {
		t.Error("lab-inputs.sh does not give the two images the release's version")
	}
}

// web-images.sh builds the two dashboards from the packages that are installed already: no secret mount, no save, and no app
// is built on a deps image that failed.
//
// Mutation: a --secret or a docker save in the script, DEPS_STAGE or CTRLZ_VERSION dropped, or set -e dropped.
func TestWebImagesBuildsFromTheInstalledPackages(t *testing.T) {
	tmp := t.TempDir()
	bin := filepath.ToSlash(filepath.Join(tmp, "bin"))
	writeExec(t, bin+"/docker", "#!/bin/sh\necho \"$*\" >>\"$FAKE_ASKED\"\ncase \"$*\" in *\"$FAKE_FAIL\"*) exit 1 ;; esac\n")
	script := repoPath(t, "scripts", "vmlab", "web-images.sh")
	run := func(name, fail string, args ...string) (bashRun, []string) {
		asked := filepath.ToSlash(filepath.Join(tmp, name))
		r := runBashFile(t, []string{"FAKE_ASKED=" + asked, "FAKE_FAIL=" + fail, "PATH=" + bin + string(os.PathListSeparator) + os.Getenv("PATH")}, script, args...)
		b, _ := os.ReadFile(asked)
		return r, strings.Split(strings.TrimSuffix(string(b), "\n"), "\n")
	}
	app := func(a string) string {
		return "build -f deploy/docker/web.Dockerfile --build-arg APP=" + a + " --build-arg CTRLZ_VERSION=lab --build-arg DEPS_STAGE=ctrlz/web-deps:ci -t ctrlz/web-" + a + ":lab ."
	}
	want := []string{"build -f deploy/docker/web-deps.Dockerfile -t ctrlz/web-deps:ci .", "image inspect ctrlz/web-deps:ci", app("panel"), app("admin")}
	if r, got := run("good", "never-asked", "lab"); r.code != 0 || !slices.Equal(got, want) {
		t.Errorf("exit %d, docker was asked %q, want %q", r.code, got, want)
	}
	if r, got := run("failed", "web-deps.Dockerfile", "lab"); r.code == 0 || len(got) != 1 {
		t.Errorf("a failed deps build: exit %d, docker was asked %q", r.code, got)
	}
	for name, args := range map[string][]string{"none": {}, "two words": {"a b"}, "an option": {"--load;x"}} {
		if r, got := run(name, "never-asked", args...); r.code != 2 || !strings.Contains(r.stderr, "web-images: usage: web-images.sh TAG") || got[0] != "" {
			t.Errorf("%s: exit %d, stderr %q, docker was asked %q", name, r.code, r.stderr, got)
		}
	}
}

// No script of the lab names the HeroUI install credential: the lab's job never holds it, and the one job that does builds
// the images before it calls web-images.sh.
//
// Mutation: a script under scripts/vmlab that reads or passes the variable again.
func TestNoScriptOfTheLabNamesTheInstallCredential(t *testing.T) {
	files, err := filepath.Glob(filepath.Join("..", "..", "scripts", "vmlab", "*"))
	if err != nil || len(files) < 10 {
		t.Fatalf("scripts/vmlab holds %d files (%v)", len(files), err)
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "HEROUI_AUTH_TOKEN") {
			t.Errorf("%s names HEROUI_AUTH_TOKEN", filepath.Base(f))
		}
	}
}

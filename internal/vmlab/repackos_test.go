package vmlab

// The three os_debs sets of the scenario osupgrade (T-360, p6-ops 11.6.1): release-debs.sh repack-os (release-os-lab.sh) makes them
// from packages the lab already holds, lab-inputs.sh turns them into bundle directories and lab-release.sh signs them. What the lines
// added to a postinst do is run in sh here; what apt and dpkg make of the sets is theirs to decide, so a real apt in the pinned image
// holds that (TestRepackOSSetsOnARealApt, which needs Docker and runs on GitHub).

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// The failing lines fail only a configure with the file missing, and the waiting ones wait only while the hold file exists, at most
// 300 s. The paths of the machine are replaced by a directory of the test, and sleep by a function that counts.
//
// Mutations: drop the `$1 = configure` guard of either (the unwinding run of a postinst fails, or waits); test the ready file the
// wrong way round; write the marker after the wait (the cut would have nothing to look for); wait without a bound, or with another
// one; end a wait that the hold file still asks for.
func TestRepackOSPostinstLinesInSh(t *testing.T) {
	out, _, _ := runBash(t, `set -eu
lab=$LABDIR/../release-os-lab.sh
mkdir -p "$WORK/run"
f=$WORK/fail.sh
{ printf '#!/bin/sh\nset -e\n'; sh "$lab" preamble fail less | sed "s|/etc/ctrlzlab-ready|$WORK/ready|g"; echo 'echo configured'; } >"$f"
rc=0; sh "$f" configure >"$WORK/o" 2>"$WORK/e" || rc=$?
echo "missing=$rc said=$(cat "$WORK/o")"
cat "$WORK/e"
rc=0; sh "$f" abort-upgrade >/dev/null || rc=$?; echo "unwinding=$rc"
: >"$WORK/ready"
rc=0; sh "$f" configure >"$WORK/o" || rc=$?; echo "ready=$rc said=$(cat "$WORK/o")"

h=$WORK/hold.sh
{ printf '#!/bin/sh\nset -e\n'
cat <<'SLEEP'
n=0
sleep() {
	n=$((n + 1))
	[ -e "$RUN/ctrlzlab-held.containerd.io" ] || exit 7
	[ "$n" -ne "$LIFT" ] || rm "$RUN/ctrlzlab-hold.containerd.io"
	[ "$n" -lt 400 ] || exit 8
}
SLEEP
sh "$lab" preamble hold containerd.io | sed "s|/run/|$WORK/run/|g"
echo 'echo "slept=$n"'; } >"$h"
run() { # NAME ARG HOLD LIFT
	rm -f "$WORK/run/"*
	[ "$3" = no ] || : >"$WORK/run/ctrlzlab-hold.containerd.io"
	rc=0; said=$(RUN="$WORK/run" LIFT=$4 sh "$h" "$2") || rc=$?
	m=no; [ ! -e "$WORK/run/ctrlzlab-held.containerd.io" ] || m=yes
	echo "$1=$rc $said marker=$m"
}
run free configure no 0
run lifted configure yes 3
run never configure yes 0
run unwind-held abort-upgrade yes 0
`)
	for _, want := range []string{
		"missing=1 said=\n",
		"ctrlzlab: the postinst of less fails while ",
		"/ready is missing: create it, then run the upgrade again with --repair",
		"unwinding=0\n",
		"ready=0 said=configured\n",
		"free=0 slept=0 marker=yes\n",
		"lifted=0 slept=3 marker=yes\n",
		"never=0 slept=300 marker=yes\n",
		"unwind-held=0 slept=0 marker=no\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the lines did not print %q:\n%s", want, out)
		}
	}
}

// repack-os refuses before it starts a container: without its input, and with an image that is not pinned by digest.
//
// Mutations: leave out the check of --from (the container gets an empty mount), or of the image.
func TestRepackOSRefusesBeforeAContainer(t *testing.T) {
	tmp := t.TempDir()
	out := filepath.ToSlash(filepath.Join(tmp, "out"))
	script := repoPath(t, "scripts", "release-debs.sh")
	r := runBashFile(t, []string{"RELEASE_APT_IMAGE=ubuntu:24.04@sha256:" + strings.Repeat("a", 64)}, script, "repack-os", "--out", out)
	if r.code != 1 || !strings.Contains(r.stderr, "repack-os needs --from") {
		t.Errorf("without --from: exit %d, stderr %q", r.code, r.stderr)
	}
	r = runBashFile(t, []string{"RELEASE_APT_IMAGE=ubuntu:24.04"}, script, "repack-os", "--from", filepath.ToSlash(tmp), "--out", out)
	if r.code != 1 || !strings.Contains(r.stderr, "RELEASE_APT_IMAGE") {
		t.Errorf("an image with no digest: exit %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Stat(out); err == nil {
		t.Error("a refused repack-os made its output directory")
	}
}

// lab-inputs.sh hands repack-os the gathered os set with the panel host's two Docker packages and nothing else of debs/, and makes a
// bundle directory of each of the three sets, the good one as the lab's os_debs bundle. Here kind_dir and os_sets are the script's
// own, over a stand-in release-debs.sh.
//
// Mutations: leave a Docker package out of the input (the good set restarts nothing on the panel host); build the os_debs directory
// from the gathered set again; swap two of the three sets; keep the staging copy; call os_sets before the Docker packages are there.
func TestLabInputsBuildsTheThreeOSSets(t *testing.T) {
	out, _, _ := runBash(t, `set -Eeuo pipefail
REPO=$WORK/repo IN=$WORK/in
mkdir -p "$REPO/scripts" "$IN/gather/os-debs" "$IN/debs"
for f in less nano other; do : >"$IN/gather/os-debs/$f.deb"; done
for f in docker-ce docker-ce-cli containerd-io docker-compose-plugin chrony; do : >"$IN/debs/$f.deb"; done
cat >"$REPO/scripts/release-debs.sh" <<'STANDIN'
[ "$1" = repack-os ] && [ "$2" = --from ] && [ "$4" = --out ] || exit 9
ls "$3" | tr '\n' ' ' >"$SAW"
for s in good bad cut; do mkdir -p "$5/$s"; : >"$5/$s/$s.deb"; echo "list of $s" >"$5/$s/packages.txt"; done
STANDIN
export SAW=$WORK/saw
eval "$(sed -n '/^kind_dir() {$/,/^}$/p' "$LABDIR/lab-inputs.sh")"
eval "$(sed -n '/^os_sets() {$/,/^}$/p' "$LABDIR/lab-inputs.sh")"
echo '# apply' >"$WORK/apply-debs.sh"
os_sets "$WORK/apply-debs.sh"
echo "input=$(cat "$SAW")"
for k in os_debs os-bad os-cut; do
	echo "$k=$(ls "$IN/kinds/$k/debs") $(cat "$IN/kinds/$k/packages.txt") $(cat "$IN/kinds/$k/apply-debs.sh")"
done
[ -e "$IN/gather/os-lab-in" ] || echo stage=gone
`)
	for _, want := range []string{
		"input=containerd-io.deb docker-ce.deb less.deb nano.deb other.deb \n",
		"os_debs=good.deb list of good # apply\n",
		"os-bad=bad.deb list of bad # apply\n",
		"os-cut=cut.deb list of cut # apply\n",
		"stage=gone\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("os_sets did not print %q:\n%s", want, out)
		}
	}

	b, err := os.ReadFile(repoPath(t, "scripts", "vmlab", "lab-inputs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	build := text[strings.Index(text, "\ndo_build() {"):]
	docker, sets := strings.Index(build, `release-debs.sh" docker `), strings.Index(build, "\n  os_sets \"$apply\"\n")
	if docker < 0 || sets < docker {
		t.Errorf("do_build does not call os_sets after it fetched the Docker packages (%d, %d)", docker, sets)
	}
	if strings.Contains(build, "kind_dir os_debs ") {
		t.Error("do_build makes an os_debs directory of its own beside os_sets")
	}
}

// repackStandIns makes, in /in, a small package for each that repack-os looks for, at versions of the shape of the real ones (Docker's
// has an epoch and tildes), and one more that stands for the rest of the gathered set.
const repackStandIns = `
set -eu
build() { # NAME VERSION DEPENDS POSTINST
	d=$(mktemp -d)
	chmod 0755 "$d"
	mkdir -p "$d/DEBIAN" "$d/usr/share/ctrlz-standin/$1"
	echo "$2" >"$d/usr/share/ctrlz-standin/$1/version"
	printf 'Package: %s\nVersion: %s\nArchitecture: all\nMaintainer: t <t@invalid>\nDescription: stand-in\n' "$1" "$2" >"$d/DEBIAN/control"
	[ -z "$3" ] || printf 'Depends: %s\n' "$3" >>"$d/DEBIAN/control"
	if [ -n "$4" ]; then
		printf '#!/bin/sh\nset -e\n%s\n' "$4" >"$d/DEBIAN/postinst"
		chmod 0755 "$d/DEBIAN/postinst"
	fi
	dpkg-deb --root-owner-group -b "$d" "/in/$1.deb" >/dev/null
}
build less 590-2 '' 'echo "$1" >>/var/tmp/less.configured'
build nano 7.2-2 libc6 ''
build docker-ce '5:29.0.0-1~ubuntu.24.04~noble' 'containerd.io (>= 1.0)' 'echo "$1" >>/var/tmp/docker.configured'
build containerd.io '2.0.0-1~ubuntu.24.04~noble' '' ''
build ctrlz-other 1.0 '' ''
`

// repackOnARealApt runs the real apply-debs.sh over the three sets on a host with the originals, as a node and then as the panel
// host. It is PID 1 of its container, so `kill -9 -1` ends everything else at once, which is as near to a power cut as a container
// comes; /run is emptied after it, as a boot empties it.
const repackOnARealApt = `
set -u
for s in good bad cut; do
	mkdir -p "/stage/$s/debs"
	cp "/sets/$s/"*.deb "/stage/$s/debs/"
done
run() { # NAME SET [--repair]
	name=$1 which=$2
	shift 2
	rc=0
	sh /apply/apply-debs.sh os --stage "/stage/$which" "$@" >"/tmp/$name.log" 2>&1 || rc=$?
	sed "s/^/$name: /" "/tmp/$name.log"
	echo "T $name=$rc"
}
st() { echo "T $1 $2=$(dpkg-query -W -f='${db:Status-Status} ${Version}' "$2" 2>/dev/null || echo absent)"; }
states() { for p in less nano containerd.io docker-ce; do st "$1" "$p"; done; }
# held PKG: waits until the postinst of PKG has said it waits.
held() {
	i=0
	while [ ! -e "/run/ctrlzlab-held.$1" ] && [ "$i" -lt 600 ]; do
		sleep 0.2
		i=$((i + 1))
	done
	[ -e "/run/ctrlzlab-held.$1" ] || echo "T $1 never waited"
}

dpkg -i /in/less.deb /in/nano.deb /in/ctrlz-other.deb >/dev/null
run node good
states node
dpkg -i /in/containerd.io.deb /in/docker-ce.deb >/dev/null
run panel good
states panel
echo "T docker postinst ran: $(tr '\n' ' ' </var/tmp/docker.configured)"

run bad bad
states bad
run again bad
: >/etc/ctrlzlab-ready
: >/var/tmp/less.configured
run repair bad --repair
states repair
# The lines of less's own postinst come after the added ones, and still run.
echo "T less postinst ran at the repair: $(tr '\n' ' ' </var/tmp/less.configured)"
rm /etc/ctrlzlab-ready

# A marker an earlier run left would be taken for this run's: each wait starts with none.
rm -f /run/ctrlzlab-held.*
: >/run/ctrlzlab-hold.containerd.io
run cut cut >/tmp/cut.out 2>&1 &
held containerd.io
st held containerd.io
kill -9 -1
wait
rm -f /run/ctrlzlab-hold.* /run/ctrlzlab-held.*
run after-cut cut
run cut-repair cut --repair
states cut-repair

dpkg -i /in/less.deb /in/nano.deb /in/containerd.io.deb /in/docker-ce.deb >/dev/null 2>&1
rm -f /run/ctrlzlab-held.*
: >/run/ctrlzlab-hold.less
run second cut >/tmp/second.out 2>&1 &
held less
st held-less less
rm /run/ctrlzlab-hold.less
wait
cat /tmp/second.out
states second
`

// What the sets are for is decided by apt and dpkg: the versions are above the originals', a node takes only what it has, a failing
// postinst leaves less half-configured and nano unpacked (exit 14, then 10, then --repair), and a set cut while a postinst waits is
// finished by --repair without waiting again. The script is the one the pinned copy of the host tool's tests runs.
//
// Mutations: revisions that dpkg does not order above the originals or above each other; the failing lines in another package, or none;
// nano without the new dependency (dpkg configures it, and nothing is left unpacked); a hold that does not wait (nothing is half
// configured at the cut); a cut set whose lines still fail or wait on a boot that emptied /run; an epoch or a colon in a file name; a
// packages.txt that does not match the files; an input without one of the four taken as if it had it.
func TestRepackOSSetsOnARealApt(t *testing.T) {
	if testing.Short() {
		t.Skip("-short: container tests skipped")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Fatal("docker is required for this test (use -short to skip)")
	}
	lab, err := os.ReadFile(repoPath(t, "scripts", "vmlab", "lab-inputs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`RELEASE_APT_IMAGE:-(ubuntu:24\.04@sha256:[0-9a-f]{64})\}`).FindSubmatch(lab)
	if m == nil {
		t.Fatal("lab-inputs.sh names no pinned RELEASE_APT_IMAGE")
	}
	image := string(m[1])
	tmp := t.TempDir()
	in, sets := filepath.Join(tmp, "in"), filepath.Join(tmp, "sets")
	if err := os.MkdirAll(in, 0o755); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	// This run pulls the image; release-debs.sh starts its own with --pull never.
	b, err := deploy.DockerRun(ctx, image, []string{"--rm", "--network", "none", "-v", in + ":/in", "--entrypoint", "sh"}, "-c",
		strings.ReplaceAll(repackStandIns, "\r\n", "\n")).CombinedOutput()
	if err != nil {
		t.Fatalf("the stand-in packages: %v\n%s", err, b)
	}
	env := []string{"RELEASE_APT_IMAGE=" + image}
	script := repoPath(t, "scripts", "release-debs.sh")
	r := runBashFile(t, env, script, "repack-os", "--from", filepath.ToSlash(in), "--out", filepath.ToSlash(sets))
	if r.code != 0 {
		t.Fatalf("repack-os: exit %d\n%s%s", r.code, r.stdout, r.stderr)
	}
	checkRepackedSet(t, filepath.Join(sets, "good"), []string{
		"containerd.io 2.0.0-1~ubuntu.24.04~noble+ctrlzlab1", "ctrlz-other 1.0", "docker-ce 5:29.0.0-1~ubuntu.24.04~noble+ctrlzlab1",
		"less 590-2+ctrlzlab1", "nano 7.2-2+ctrlzlab1"})
	checkRepackedSet(t, filepath.Join(sets, "bad"), []string{"less 590-2+ctrlzlab2", "nano 7.2-2+ctrlzlab2"})
	checkRepackedSet(t, filepath.Join(sets, "cut"), []string{
		"containerd.io 2.0.0-1~ubuntu.24.04~noble+ctrlzlab3", "docker-ce 5:29.0.0-1~ubuntu.24.04~noble+ctrlzlab3",
		"less 590-2+ctrlzlab3", "nano 7.2-2+ctrlzlab3"})

	// The script of the set is the copy the host tool's tests pin to the Node's.
	apply := repoPath(t, "internal", "hostcli", "testdata", "apply-debs.sh")
	b, err = deploy.DockerRun(ctx, image, []string{"--rm", "--network", "none", "-v", in + ":/in:ro", "-v", sets + ":/sets:ro",
		"-v", filepath.Dir(filepath.FromSlash(apply)) + ":/apply:ro", "--entrypoint", "sh"}, "-c",
		strings.ReplaceAll(repackOnARealApt, "\r\n", "\n")).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, b)
	}
	got := string(b)
	const (
		c1 = "installed 2.0.0-1~ubuntu.24.04~noble+ctrlzlab1"
		d1 = "installed 5:29.0.0-1~ubuntu.24.04~noble+ctrlzlab1"
		c3 = "installed 2.0.0-1~ubuntu.24.04~noble+ctrlzlab3"
		d3 = "installed 5:29.0.0-1~ubuntu.24.04~noble+ctrlzlab3"
	)
	for _, want := range []string{
		"T node=0\n",
		"T node less=installed 590-2+ctrlzlab1\n", "T node nano=installed 7.2-2+ctrlzlab1\n",
		"T node containerd.io=absent\n", "T node docker-ce=absent\n",
		"T panel=0\n", "T panel containerd.io=" + c1 + "\n", "T panel docker-ce=" + d1 + "\n",
		// Docker's own postinst still runs after the lines added to the others, on the install and on the upgrade.
		"T docker postinst ran: configure configure \n",
		"T bad=14\n", "ctrlzlab: the postinst of less fails while /etc/ctrlzlab-ready is missing",
		"T bad less=half-configured 590-2+ctrlzlab2\n", "T bad nano=unpacked 7.2-2+ctrlzlab2\n", "T bad docker-ce=" + d1 + "\n",
		"T again=10\n",
		"T repair=0\n", "T repair less=installed 590-2+ctrlzlab2\n", "T repair nano=installed 7.2-2+ctrlzlab2\n",
		"T less postinst ran at the repair: configure \n",
		"T held containerd.io=half-configured 2.0.0-1~ubuntu.24.04~noble+ctrlzlab3\n",
		"T after-cut=10\n",
		"T cut-repair=0\n", "T cut-repair containerd.io=" + c3 + "\n", "T cut-repair docker-ce=" + d3 + "\n",
		"T cut-repair less=installed 590-2+ctrlzlab3\n", "T cut-repair nano=installed 7.2-2+ctrlzlab3\n",
		"T held-less less=half-configured 590-2+ctrlzlab3\n",
		"T second=0\n", "T second less=installed 590-2+ctrlzlab3\n", "T second docker-ce=" + d3 + "\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("the container did not print %q", want)
		}
	}
	if t.Failed() {
		t.Log(got)
	}

	// An input without one of the four stops by name and writes no set.
	if err := os.Remove(filepath.Join(in, "nano.deb")); err != nil {
		t.Fatal(err)
	}
	none := filepath.Join(tmp, "none")
	r = runBashFile(t, env, script, "repack-os", "--from", filepath.ToSlash(in), "--out", filepath.ToSlash(none))
	if r.code == 0 || !strings.Contains(r.stderr, "the input holds 0 files of nano") {
		t.Errorf("an input without nano: exit %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Stat(filepath.Join(none, "good")); err == nil {
		t.Error("an input without nano made a set")
	}
}

// checkRepackedSet holds a set to the files it lists: one file a package, the versions wanted, the sums, and names that a node and the
// host tool take (the Node's debsPath, which refuses a colon).
func checkRepackedSet(t *testing.T, dir string, want []string) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, "packages.txt"))
	if err != nil {
		t.Fatal(err)
	}
	name := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~-]*\.deb$`)
	var got []string
	for _, line := range strings.Split(strings.TrimSpace(string(b)), "\n") {
		f := strings.Fields(line)
		if len(f) != 4 {
			t.Fatalf("a line of packages.txt is %q", line)
		}
		got = append(got, f[0]+" "+f[1])
		if !name.MatchString(f[3]) {
			t.Errorf("%s: a node refuses the file name %q", dir, f[3])
		}
		deb, err := os.ReadFile(filepath.Join(dir, f[3]))
		if err != nil {
			t.Fatal(err)
		}
		if sum := sha256.Sum256(deb); hex.EncodeToString(sum[:]) != f[2] {
			t.Errorf("%s: the sum of %s does not match packages.txt", dir, f[3])
		}
	}
	slices.Sort(got)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s holds %q, want %q", dir, got, want)
	}
	debs, err := filepath.Glob(filepath.Join(dir, "*.deb"))
	if err != nil || len(debs) != len(want) {
		t.Errorf("%s holds the files %v (%v), want %d", dir, debs, err, len(want))
	}
}

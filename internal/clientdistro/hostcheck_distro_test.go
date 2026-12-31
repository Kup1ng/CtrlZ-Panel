package clientdistro

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostcheck"
)

// TestInstallCheckOnADistribution is the part of spec p6-ops 11.6 that the VM lab leaves out ("install --check on real 22.04 and
// 26.04 images, refused with no change on disk", T-365): the two programs a panel owner runs first, `ctrlz-host install --check`
// and `scripts/install/server.sh panel install`, on the real Ubuntu images that are not 24.04. A container is enough for it,
// because every refusal of step 1 that is judged here comes before anything that needs systemd, Docker or a network: the host
// check reads /etc/os-release and refuses at once. So the job needs no VM and no privileged container, and the rows are two more
// rows of the distro job, run with this test and not with TestLinuxScriptOnADistribution.
//
// What each part guards:
//
//	the image is what it says       /etc/os-release of the container reads ubuntu and the row's version, so a digest pasted
//	                                under the wrong row cannot pass as a refusal of the right one
//	ctrlz-host install --check      exit 21 (hostcheck.CodeNotUbuntu) with the words of the refusal, and not another refusal
//	                                that happens to come first (a missing root file or a wrong hash would exit differently)
//	server.sh panel install         exit 1 with "this host is not Ubuntu 24.04; nothing was changed", and the host tool is
//	                                never started
//	no change on disk               the whole root file system of the container (names, kinds, modes, owners, sizes, mtimes,
//	                                and the hash of every file under /etc, /opt, /usr/local, /var/lib, /var/tmp, /root, /tmp and /run) is
//	                                the same before and after both programs. The control at the end plants a file and shows
//	                                that the snapshot sees it, so a snapshot that lists nothing cannot pass for "unchanged".
//
// The job builds the host tool for the container (CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o FILE ./cmd/ctrlz-host: a
// static binary, because the image's libc is older than the runner's) and passes it as CTRLZ_HOST_BIN. Go cannot build it from here:
// internal/toolcmd takes no `go build`. CTRLZ_DISTRO_ID is ubuntu-22.04 or ubuntu-26.04 and CTRLZ_DISTRO_IMAGE the image of the
// row, pinned by digest, which the job pulled; DockerRun brings it only if it is missing.
func TestInstallCheckOnADistribution(t *testing.T) {
	if os.Getenv("CTRLZ_DISTRO_TEST") != "1" {
		t.Skip("CTRLZ_DISTRO_TEST is not 1: this test starts a container of a distribution image, so only the job distro runs it")
	}
	d, ok := installCheckRows()[os.Getenv("CTRLZ_DISTRO_ID")]
	if !ok {
		// A skip here would hide a wrong row of the job, so this stays fatal. The switch and the id are shared with
		// TestLinuxScriptOnADistribution: whoever runs the package with CTRLZ_DISTRO_TEST=1 and no -run gets this message on
		// every other row, and has to select the test.
		t.Fatalf("CTRLZ_DISTRO_ID %q is not one of the images this test refuses on (%s): run this test alone, with -run '^TestInstallCheckOnADistribution$', and only on the rows %s", os.Getenv("CTRLZ_DISTRO_ID"), strings.Join(installCheckIDs(), ", "), strings.Join(installCheckIDs(), " and "))
	}
	image := imageFor(t, d)
	bin := os.Getenv("CTRLZ_HOST_BIN")
	if bin == "" {
		t.Fatal("CTRLZ_HOST_BIN is not set: the job builds ctrlz-host (static, linux/amd64) and names it here")
	}
	hostBin, err := os.ReadFile(bin)
	if err != nil {
		t.Fatalf("CTRLZ_HOST_BIN: %v", err)
	}
	sum := sha256.Sum256(hostBin)

	// What the container sees under /lab, read-only: the host tool, the script, a root file (any bytes: the hash given below
	// does not match them, and the refusal comes before they are read as a root) and a release file.
	lab := t.TempDir()
	repo := repoRoot(t)
	script, err := os.ReadFile(filepath.Join(repo, "scripts", "install", "server.sh"))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		data []byte
		mode os.FileMode
	}{
		"ctrlz-host":    {hostBin, 0o755},
		"server.sh":     {script, 0o644},
		"root.json":     {[]byte("{}\n"), 0o644},
		"release.ctrlz": {[]byte("not a release\n"), 0o644},
	} {
		if err := os.WriteFile(filepath.Join(lab, name), c.data, c.mode); err != nil {
			t.Fatal(err)
		}
	}

	name := "ctrlz-hostcheck-" + d.ID
	m := &machine{t: t, name: name}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	_, _ = deploy.Docker(ctx, "rm", "-f", name).CombinedOutput()
	cancel()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		_, _ = deploy.Docker(ctx, "rm", "-f", name).CombinedOutput()
	})
	// No network: nothing here may need one, and a refusal that waited for one would show as a timeout. Root inside, as the
	// owner runs it with sudo; the image's own entrypoint is replaced by sleep so exec can run the programs one by one.
	ctx, cancel = context.WithTimeout(context.Background(), 10*time.Minute)
	out, err := deploy.DockerRun(ctx, image, []string{"-d", "--name", name, "--network", "none", "-v", lab + ":/lab:ro", "--entrypoint", "sleep"}, "3600").CombinedOutput()
	cancel()
	if err != nil {
		t.Fatalf("starting the container: %v\n%s", err, clip(string(out)))
	}

	if r := m.run(time.Minute, ". /etc/os-release && echo \"$ID $VERSION_ID\" && id -u"); r.rc != 0 || strings.TrimSpace(r.out) != "ubuntu "+d.Tag+"\n0" {
		t.Fatalf("the container is not Ubuntu %s as root (rc %d): %s", d.Tag, r.rc, clip(r.out))
	}

	// The snapshot must be stable before anything runs, or "unchanged" would mean nothing.
	before := m.snapshotDisk()
	if again := m.snapshotDisk(); again != before {
		t.Fatalf("the disk snapshot of an idle container differs from itself:\n%s", diffLines(before, again))
	}

	zeros := strings.Repeat("0", 64)
	installArgs := "install --check --root-hash " + zeros + " --root /lab/root.json /lab/release.ctrlz"
	t.Run("ctrlz-host", func(t *testing.T) {
		m := &machine{t: t, name: name}
		r := m.run(2*time.Minute, "/lab/ctrlz-host "+installArgs)
		if r.rc != hostcheck.CodeNotUbuntu {
			t.Errorf("exit %d, want %d (not Ubuntu 24.04): %s", r.rc, hostcheck.CodeNotUbuntu, clip(r.out))
		}
		if want := "Ubuntu 24.04 only (this is ubuntu " + d.Tag + ")"; !strings.Contains(r.out, want) {
			t.Errorf("the refusal does not say %q: %s", want, clip(r.out))
		}
	})
	// The same refusal with no root file at all, as an owner meets it who tries the command before anything is copied: the system is judged
	// first (T-365).
	//
	// Mutation: read the root file before the system in hostops.Install, and this exits 1.
	t.Run("ctrlz-host with no root file", func(t *testing.T) {
		m := &machine{t: t, name: name}
		r := m.run(2*time.Minute, "cd /tmp && /lab/ctrlz-host install --check --root-hash "+zeros+" /lab/release.ctrlz")
		if r.rc != hostcheck.CodeNotUbuntu {
			t.Errorf("exit %d, want %d (not Ubuntu 24.04): %s", r.rc, hostcheck.CodeNotUbuntu, clip(r.out))
		}
	})
	t.Run("server.sh", func(t *testing.T) {
		m := &machine{t: t, name: name}
		r := m.run(2*time.Minute, "sh /lab/server.sh panel --host-bin /lab/ctrlz-host --host-sha256 "+hex.EncodeToString(sum[:])+" "+installArgs)
		if r.rc != 1 {
			t.Errorf("exit %d, want 1: %s", r.rc, clip(r.out))
		}
		if want := "this host is not Ubuntu 24.04; nothing was changed"; !strings.Contains(r.out, want) {
			t.Errorf("the refusal does not say %q: %s", want, clip(r.out))
		}
		// The host tool is run only after the hash check, and the hash check is after the host check: no line of it may be here.
		if strings.Contains(r.out, "matches its SHA-256") {
			t.Errorf("the script went on to the host tool on a host it refuses: %s", clip(r.out))
		}
	})

	after := m.snapshotDisk()
	if after != before {
		t.Errorf("the container's disk changed (a line starting with < is from before, > from after):\n%s", diffLines(before, after))
	}

	// The control: a file the snapshot has to see.
	if r := m.run(time.Minute, "touch /var/tmp/ctrlz-control"); r.rc != 0 {
		t.Fatalf("the control file: %s", clip(r.out))
	}
	if m.snapshotDisk() == before {
		t.Error("the disk snapshot did not see a new file: it would not see a change made by the programs either")
	}
}

// installCheckRows are the images this test refuses on: the two Ubuntu releases that the panel host is not (24.04 is the
// panel host, and the VM lab installs on it).
// A function and not a variable, and JSON and not a literal: the image lint reads an Image field written as a string.
func installCheckRows() map[string]distro {
	const rows = `[
  {"id": "ubuntu-22.04", "family": "debian", "image": "ubuntu", "tag": "22.04"},
  {"id": "ubuntu-26.04", "family": "debian", "image": "ubuntu", "tag": "26.04"}
]`
	var list []distro
	if err := json.Unmarshal([]byte(rows), &list); err != nil {
		panic(err)
	}
	out := map[string]distro{}
	for _, d := range list {
		out[d.ID] = d
	}
	return out
}

func installCheckIDs() []string {
	var ids []string
	for id := range installCheckRows() {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	return ids
}

// snapshotDiskScript lists the root file system of the container: every entry with its kind, mode, owner and size and the time
// it was last written, then the hash of every file in the directories a program of the host tool would write to. /proc, /sys
// and /dev are the container runtime's own and change by themselves. /tmp and /run are listed on purpose: in a --network none
// container that only sleeps nothing writes there, and a scratch file left by install --check or server.sh would land exactly
// there, so leaving them out would hide it. sort spills to /dev/shm (inside the pruned /dev) and not to /tmp, so the snapshot
// does not touch /tmp itself. /lab is a mount of another file system, and -xdev does not enter it.
const snapshotDiskScript = `
export LC_ALL=C
{
find / -xdev \( -path /proc -o -path /sys -o -path /dev \) -prune -o -printf 'entry %p %y %m %U:%G %s %T@ %l\n'
find /etc /opt /usr/local /var/lib /var/tmp /root /tmp /run -xdev -type f -exec sha256sum {} + 2>/dev/null
} | sort -T /dev/shm
`

func (m *machine) snapshotDisk() string {
	m.t.Helper()
	r := m.run(5*time.Minute, snapshotDiskScript)
	if r.rc != 0 || !strings.Contains(r.out, "entry / ") {
		m.t.Fatalf("the snapshot of the container's disk failed (rc %d): %s", r.rc, clip(r.out))
	}
	return r.out
}

// diffLines lists the lines that are in one text and not in the other, at most 40 of them.
func diffLines(a, b string) string {
	in := func(s string) map[string]bool {
		set := map[string]bool{}
		for _, l := range strings.Split(s, "\n") {
			set[l] = true
		}
		return set
	}
	sa, sb := in(a), in(b)
	var out []string
	for _, l := range strings.Split(a, "\n") {
		if !sb[l] {
			out = append(out, "< "+l)
		}
	}
	for _, l := range strings.Split(b, "\n") {
		if !sa[l] {
			out = append(out, "> "+l)
		}
	}
	if len(out) > 40 {
		out = append(out[:40], fmt.Sprintf("... and %d more", len(out)-40))
	}
	return strings.Join(out, "\n")
}

// The pieces of this test that need no Docker run in every shard, so a typo in the table or in the script does not wait for the
// job.
func TestInstallCheckRowsAreTheRefusedImages(t *testing.T) {
	if got := strings.Join(installCheckIDs(), ","); got != "ubuntu-22.04,ubuntu-26.04" {
		t.Fatalf("rows %s", got)
	}
	digest := "@sha256:" + strings.Repeat("c", 64)
	for id, d := range installCheckRows() {
		if err := checkImage(d, "ubuntu:"+d.Tag+digest); err != nil {
			t.Errorf("%s: its own image refused: %v", id, err)
		}
		other := "24.04"
		if d.Tag == other {
			t.Errorf("%s is the panel host's own release, which this test must not refuse", id)
		}
		if err := checkImage(d, "ubuntu:"+other+digest); err == nil {
			t.Errorf("%s: the image of another release was accepted", id)
		}
		if err := checkImage(d, "ubuntu:"+d.Tag); err == nil {
			t.Errorf("%s: an image with no digest was accepted", id)
		}
	}
}

func TestDiskDiffNamesAChangedLine(t *testing.T) {
	a := "entry / d 755 0:0 4096 1.0 \nentry /etc/x f 644 0:0 3 1.0 \n"
	if d := diffLines(a, a); d != "" {
		t.Errorf("equal texts differ: %q", d)
	}
	b := strings.Replace(a, "644 0:0 3", "644 0:0 4", 1)
	d := diffLines(a, b)
	if !strings.Contains(d, "< entry /etc/x f 644 0:0 3") || !strings.Contains(d, "> entry /etc/x f 644 0:0 4") {
		t.Errorf("the diff does not show the changed line: %q", d)
	}
}

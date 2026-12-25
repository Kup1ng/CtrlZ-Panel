package vmlab

import (
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/deploy"
)

// What scripts/release-apt-index.sh rests on is decided by apt, so it is held against the apt of the image the gather runs in, not
// only against the stand-ins of inputs_test.go. The container has no network. It needs Docker, like the other container tests.
//
//	plain=0    `apt-get update` alone calls an archive it cannot reach a success: the hazard the script is there for
//	offline=1  apt_index ends the run there
//	whole=0    apt_index reads what a real `apt-cache policy` prints: a local archive with the three pockets passes
//	stale=1    it reads the Date in the Release files apt keeps: an old noble-security is refused
//	short=1    and the same archive without noble-security is refused and named
//
// The release pocket of the archive is years old and must stay so here; the two others are dated as the run.
//
// Mutations: drop --error-on=any (offline is refused by the second look only, with other words); read another field of the release
// line, or ask for a suite or component under another name, or look for the Release files under another name (whole=1); judge
// the age of noble too (whole=1); drop the age check (stale=0).
const aptIndexOnARealApt = `
apt-get update -qq >/dev/null 2>&1; echo "plain=$?"
(apt_index gather) 2>&1; echo "offline=$?"

# A local archive in place of Ubuntu's: unsigned and trusted by its source line, one empty-bodied package a component.
rm -f /etc/apt/sources.list.d/*
: >/etc/apt/sources.list
for suite in noble noble-updates noble-security; do
	(
		set -e
		for c in main universe; do
			mkdir -p "/repo/dists/$suite/$c/binary-amd64"
			printf 'Package: stub-%s\nVersion: 1\nArchitecture: amd64\nFilename: stub.deb\nSize: 1\nDescription: stub\n\n' "$c" >"/repo/dists/$suite/$c/binary-amd64/Packages"
		done
		cd "/repo/dists/$suite"
		made="Thu, 25 Apr 2024 15:10:33 UTC"
		[ "$suite" = noble ] || made=$(LC_ALL=C date -u "+%a, %d %b %Y %H:%M:%S UTC")
		printf 'Origin: Ubuntu\nSuite: %s\nCodename: noble\nArchitectures: amd64\nComponents: main universe\nDate: %s\nSHA256:\n' "$suite" "$made" >Release
		for f in main/binary-amd64/Packages universe/binary-amd64/Packages; do
			printf ' %s %s %s\n' "$(sha256sum "$f" | cut -d' ' -f1)" "$(stat -c %s "$f")" "$f" >>Release
		done
	)
	echo "deb [trusted=yes arch=amd64] file:/repo $suite main universe" >>/etc/apt/sources.list
done
rm -rf /var/lib/apt/lists/*
(apt_index gather) 2>&1; echo "whole=$?"
apt-cache policy

sed -i 's/^Date: .*/Date: Thu, 25 Apr 2024 15:10:33 UTC/' /repo/dists/noble-security/Release
rm -rf /var/lib/apt/lists/*
(apt_index gather) 2>&1; echo "stale=$?"

sed -i '/noble-security/d' /etc/apt/sources.list
rm -rf /var/lib/apt/lists/*
(apt_index gather) 2>&1; echo "short=$?"
`

func TestAptIndexAgainstARealApt(t *testing.T) {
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
	// The image the lab gathers in, by the digest the CI pins: the reference is written there and not copied here.
	m := regexp.MustCompile(`RELEASE_APT_IMAGE:-(ubuntu:24\.04@sha256:[0-9a-f]{64})\}`).FindSubmatch(lab)
	if m == nil {
		t.Fatal("lab-inputs.sh names no pinned RELEASE_APT_IMAGE")
	}
	index, err := os.ReadFile(repoPath(t, "scripts", "release-apt-index.sh"))
	if err != nil {
		t.Fatal(err)
	}
	script := strings.ReplaceAll(string(index)+aptIndexOnARealApt, "\r\n", "\n")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	out, err := deploy.DockerRun(ctx, string(m[1]), []string{"--rm", "--network", "none", "--entrypoint", "sh"}, "-c", script).CombinedOutput()
	if err != nil {
		t.Fatalf("docker run: %v\n%s", err, out)
	}
	text := string(out)
	for _, want := range []string{
		"plain=0\n",
		"gather: an index of the archive was not fetched\noffline=1\n",
		"whole=0\n",
		"gather: the index of noble-security is dated Thu, 25 Apr 2024 15:10:33 UTC, more than 14 days ago",
		"\nstale=1\n",
		"gather: apt holds no index of: noble-security/main noble-security/universe\nshort=1\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the container did not print %q:\n%s", want, text)
		}
	}
}

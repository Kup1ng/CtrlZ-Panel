package lint_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// scripts/host-debs.sh installs the release's packages with apt and no network. apt refuses a whole set that would take one installed
// package backwards, so a host that a security update had moved past the release's copy failed every install and repair (T-363). The test
// runs a copy of the script with stand-ins for dpkg-deb, dpkg-query, dpkg and apt-get, and reads which files apt was given. The stand-ins
// cannot prove how dpkg orders versions or what apt does with the rest of the set: the virtual machine lab's repair install does, with a
// package it has made newer on the host (scripts/vmlab/steps.sh hold_newer_package).

type debsRun struct {
	code int
	out  string
	apt  []string // the apt-get calls, one a line
}

// runHostDebs gives the script a debs/ of the packages in release (name to version) on a host whose dpkg database is held: name to
// "status version".
func runHostDebs(t *testing.T, release map[string]string, held map[string]string) debsRun {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		git := `C:\Program Files\Git\usr\bin\sh.exe`
		if _, statErr := os.Stat(git); statErr != nil {
			t.Skip("no sh on PATH")
		}
		sh = git
	}
	src, err := os.ReadFile(filepath.Join(repoRoot(t), "scripts", "host-debs.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// The script pins its PATH and writes /usr/sbin/policy-rc.d, both right on a host and neither usable here. Each line must still be
	// there as written, so this rewrite cannot quietly stop matching.
	body := strings.ReplaceAll(string(src), "\r\n", "\n")
	for old, repl := range map[string]string{
		"\nPATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n": "\n",
		"\nPRC=/usr/sbin/policy-rc.d\n":                                         "\nPRC=$STUB_PRC\n",
	} {
		if strings.Count(body, old) != 1 {
			t.Fatalf("host-debs.sh no longer holds the line %q", strings.TrimSpace(old))
		}
		body = strings.Replace(body, old, repl, 1)
	}
	root := t.TempDir()
	bin, debs := filepath.Join(root, "bin"), filepath.Join(root, "debs")
	for _, d := range []string{bin, debs} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path, content string) {
		if err := os.WriteFile(path, []byte(content), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	script := filepath.Join(root, "host-debs.sh")
	write(script, body)
	for pkg, v := range release {
		write(filepath.Join(debs, pkg+".deb"), "Package: "+pkg+"\nVersion: "+v+"\n")
	}
	var db strings.Builder
	for pkg, state := range held {
		db.WriteString(pkg + " " + state + "\n")
	}
	dbFile, aptLog := filepath.ToSlash(filepath.Join(root, "dpkg.db")), filepath.ToSlash(filepath.Join(root, "apt.log"))
	write(dbFile, db.String())
	write(filepath.Join(bin, "dpkg-deb"), "#!/bin/sh\nsed -n \"s/^$3: //p\" \"$2\"\n")
	write(filepath.Join(bin, "dpkg-query"), "#!/bin/sh\nfor a; do p=$a; done\nline=$(grep \"^$p \" '"+dbFile+"') || exit 1\necho \"${line#* }\"\n")
	write(filepath.Join(bin, "dpkg"), "#!/bin/sh\n[ \"$1 $3\" = '--compare-versions gt' ] || exit 2\n"+
		"[ \"$2\" != \"$4\" ] && [ \"$(printf '%s\\n%s\\n' \"$2\" \"$4\" | sort -V | tail -n 1)\" = \"$2\" ]\n")
	write(filepath.Join(bin, "apt-get"), "#!/bin/sh\necho \"$@\" >> '"+aptLog+"'\n")
	cmd := exec.Command(sh, filepath.ToSlash(script), filepath.ToSlash(debs))
	cmd.Env = append(os.Environ(), "PATH="+bin+string(os.PathListSeparator)+os.Getenv("PATH"), "STUB_PRC="+filepath.ToSlash(filepath.Join(root, "policy-rc.d")))
	out, err := cmd.CombinedOutput()
	r := debsRun{out: string(out)}
	if ee, ok := err.(*exec.ExitError); ok {
		r.code = ee.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if b, err := os.ReadFile(aptLog); err == nil {
		r.apt = strings.Split(strings.TrimSpace(string(b)), "\n")
	}
	return r
}

// Mutations: give apt every file again (the newer package is in the call); compare with lt or ge (the older or the equal one is left out);
// take any dpkg status as installed (the removed package, of which only the configuration is left, is left out).
func TestHostDebsLeavesANewerInstalledPackageAlone(t *testing.T) {
	r := runHostDebs(t,
		map[string]string{"chrony": "4.0", "nftables": "2.0", "docker-ce": "3.0", "containerd.io": "1.5", "libmnl0": "1.0"},
		map[string]string{"chrony": "installed 5.0", "nftables": "installed 1.0", "containerd.io": "installed 1.5", "libmnl0": "config-files 9.0"})
	if r.code != 0 || len(r.apt) != 2 {
		t.Fatalf("code %d, want a dry run and an install: %q\n%s", r.code, r.apt, r.out)
	}
	for _, call := range r.apt {
		if strings.Contains(call, "chrony.deb") {
			t.Errorf("apt is given a package older than the installed one: %s", call)
		}
		for _, want := range []string{"nftables.deb", "docker-ce.deb", "containerd.io.deb", "libmnl0.deb"} {
			if !strings.Contains(call, want) {
				t.Errorf("apt is not given %s: %s", want, call)
			}
		}
		if strings.Contains(call, "allow-downgrades") {
			t.Errorf("apt may downgrade: %s", call)
		}
	}
	if !strings.Contains(r.out, "chrony 5.0 is installed and newer than 4.0") {
		t.Errorf("the run does not say what it left: %q", r.out)
	}
}

// With nothing left there is nothing to ask apt, which would take `install` with no package as a request to upgrade nothing and, with a
// broken dpkg state, to repair it from sources that are switched off.
//
// Mutation: drop the early exit.
func TestHostDebsWithEverythingNewerDoesNotCallApt(t *testing.T) {
	r := runHostDebs(t, map[string]string{"chrony": "4.0"}, map[string]string{"chrony": "installed 5.0"})
	if r.code != 0 || len(r.apt) != 0 {
		t.Errorf("code %d, apt %q\n%s", r.code, r.apt, r.out)
	}
}

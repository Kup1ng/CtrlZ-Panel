package hostops

// The host takeover of `ctrlz adopt` (P7 panel conversion 6.3) where the model of windowRig can not look: what a cut leaves of a
// directory, which no outside call stands in the middle of.

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// A directory of the release layout is there with its owner or not there at all: the next run leaves a directory that exists as it
// is, so one that a failed or cut chown left under its name would stay root's, and every later night would end with a new worker that
// can not write its node file. Mutations: making a directory under its own name and giving it mode and owner after; a second run that
// trips over what the first left.
func TestAdoptMissingDirsAreWholeOrNotThere(t *testing.T) {
	for _, target := range []string{"hostfw", "ctrlz-nts"} {
		for _, how := range []string{"fails", "is cut"} {
			t.Run(target+" "+how, func(t *testing.T) {
				root := t.TempDir()
				at := func(p ...string) string { return filepath.Join(append([]string{root}, p...)...) }
				h := InstallPaths{Srv: at("srv"), Etc: at("etc"), Secrets: at("etc", "secrets"), Chrony: at("chrony"),
					EtcGroup: at("group"), HostTool: HostPaths{StateDir: at("var-host")}}
				writeAt(t, h.EtcGroup, "root:x:0:\n_chrony:x:123:\n")
				writeAt(t, filepath.Join(h.Etc, "firewall.nft"), "old\n")

				// given is what chown said of each directory, by the directory and not by its name, which may still change.
				type given struct {
					dir      os.FileInfo
					uid, gid int
				}
				var owners []given
				broken := true
				stat := func(path string) os.FileInfo {
					f, err := os.Open(path)
					if err != nil {
						t.Fatal(err)
					}
					defer f.Close()
					fi, err := f.Stat()
					if err != nil {
						t.Fatal(err)
					}
					return fi
				}
				j := &adoptJob{env: AdoptWindowEnv{Host: h, Chown: func(path string, uid, gid int) error {
					if broken && strings.Contains(filepath.Base(path), target) {
						broken = false
						if how == "is cut" {
							panic(errKilled)
						}
						return errBroken
					}
					owners = append(owners, given{stat(path), uid, gid})
					return nil
				}}}
				run := func() (err error) {
					defer func() {
						if r := recover(); r != nil {
							if r != errKilled {
								panic(r)
							}
							err = errKilled
						}
					}()
					return j.missingDirs()
				}

				dirs := map[string]dirSpec{}
				for _, d := range dirSpecs(h) {
					if d.path != h.Etc {
						dirs[d.path] = d
					}
				}
				nts := filepath.Join(h.Chrony, "ctrlz-nts")
				dirs[nts] = dirSpec{path: nts, mode: os.ModeSetgid | 0o750, uid: serviceUID}
				path := nts
				if target == "hostfw" {
					path = filepath.Join(h.Srv, "hostfw")
				}

				if err := run(); err == nil {
					t.Fatal("the first run went on over its chown")
				}
				if _, err := os.Lstat(path); !errors.Is(err, fs.ErrNotExist) {
					t.Fatalf("%s is there although its owner was not set: %v", path, err)
				}
				if err := run(); err != nil {
					t.Fatalf("the second run: %v", err)
				}
				for p, d := range dirs {
					fi := stat(p)
					uid, gid := d.uid, d.uid
					if p == nts {
						gid = 123
					}
					var last *given
					for i := range owners {
						if os.SameFile(owners[i].dir, fi) {
							last = &owners[i]
						}
					}
					if last == nil || last.uid != uid || last.gid != gid {
						t.Errorf("%s: owner %+v, want %d:%d", p, last, uid, gid)
					}
					if got := fi.Mode() & (os.ModePerm | os.ModeSetgid); runtime.GOOS != "windows" && got != d.mode {
						t.Errorf("%s: mode %v, want %v", p, got, d.mode)
					}
				}
				for _, parent := range []string{h.Srv, h.Etc, h.Chrony, root} {
					ents, err := os.ReadDir(parent)
					if err != nil {
						t.Fatal(err)
					}
					for _, e := range ents {
						if strings.HasPrefix(e.Name(), ".") {
							t.Errorf("left in %s: %s", parent, e.Name())
						}
					}
				}
			})
		}
	}
}

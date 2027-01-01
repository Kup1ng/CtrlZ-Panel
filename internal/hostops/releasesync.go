package hostops

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
)

// A repeat of `ctrlz install` with the release in use meets containers that bind files and directories of its directory. A bind mount holds
// the file or directory it was started with and not the name, so a directory that is removed and made again under the same name leaves the
// container on the removed one: Caddy's claim page was gone until a restart. Step 2 therefore keeps the directory and everything in it that
// is already right, and only replaces, one atomic rename at a time, what differs. A repeat over an undamaged release changes nothing and
// restarts nothing. What had to be replaced names the services that must be made again, and that debt is on disk before the first change.

// releaseMount is a bind mount of deploy/compose/docker-compose.yml whose source lies in the release directory: its path there and the
// services that hold it.
type releaseMount struct {
	Path     string
	Services []string
}

// releaseMounts lists every such mount. A test reads the Compose file and fails when the two differ, so a new mount cannot be left out.
func releaseMounts() []releaseMount {
	caddy, hub, pg, ch := []string{"caddy"}, []string{"hub"}, []string{"postgres"}, []string{"clickhouse"}
	vk := []string{"valkey-api", "valkey-admin"}
	return []releaseMount{
		{"deploy/compose/caddy/Caddyfile", caddy},
		{"deploy/compose/caddy/claim", caddy},
		// No release carries this directory: Docker makes it and `install` writes chrony's start mark into it (ntsMarkInRelease).
		{"deploy/chrony/nts-mark", hub},
		{"deploy/compose/postgres/postgresql.conf", pg},
		{"deploy/compose/postgres/pg_hba.conf", pg},
		{"deploy/compose/postgres/initdb", pg},
		{"migrations/postgres/bootstrap", pg},
		{"deploy/compose/postgres/entrypoint.sh", pg},
		{"deploy/compose/postgres/watchdog.sh", pg},
		{"deploy/compose/postgres/archive.sh", pg},
		{"deploy/compose/clickhouse/ctrlz.xml", ch},
		{"deploy/compose/clickhouse/users.xml", ch},
		{"deploy/compose/clickhouse/client.sh", ch},
		{"deploy/compose/valkey/valkey.conf", vk},
		{"deploy/compose/valkey/start.sh", vk},
		{"deploy/compose/valkey/maintain.sh", vk},
		{"deploy/compose/valkey/sweep.lua", vk},
		{"internal/ratelimit/lua", vk},
	}
}

// releaseMountServices is every service of releaseMounts, sorted: what is owed when the whole directory had to be made again.
func releaseMountServices() []string {
	var out []string
	for _, m := range releaseMounts() {
		out = append(out, m.Services...)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

type treeAction int

const (
	treePut    treeAction = iota // the file of the fresh copy is renamed over the path
	treeMkdir                    // the directory is made
	treeRemove                   // the entry is not of this release
	treeMode                     // the mode or owner alone differs: the entry stays the one a container holds
)

type treeChange struct {
	rel    string // slash-separated, from the release directory
	action treeAction
}

// planTree says what turns kept into fresh, a parent before its children. It reads only. The chrony mark and its directory are the one
// thing of kept that no release carries and that stays.
func planTree(fresh, kept string) ([]treeChange, error) {
	var out []treeChange
	// made holds the directories that are to be made. Nothing below one is looked at: what stands there now is a file, or the far side of
	// a link, and neither is there once the directory is.
	made := map[string]bool{}
	err := filepath.WalkDir(fresh, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == fresh {
			return err
		}
		rel, err := filepath.Rel(fresh, p)
		if err != nil {
			return err
		}
		want, err := d.Info()
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		var have os.FileInfo
		if !made[path.Dir(name)] {
			have, err = os.Lstat(filepath.Join(kept, rel))
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return err
			}
		}
		if d.IsDir() {
			switch {
			case have == nil || !have.IsDir():
				made[name] = true
				out = append(out, treeChange{name, treeMkdir})
			case !sameAttrs(have, want):
				out = append(out, treeChange{name, treeMode})
			}
			return nil
		}
		if have == nil || !have.Mode().IsRegular() || have.Size() != want.Size() {
			out = append(out, treeChange{name, treePut})
			return nil
		}
		same, err := sameBytes(p, filepath.Join(kept, rel))
		switch {
		case err != nil:
			return err
		case !same:
			out = append(out, treeChange{name, treePut})
		case sameAttrs(have, want):
		case othersCouldWrite(have, want):
			// Whoever owned it or could write it may still hold it open, and would change what root runs after the repair. They hold the old
			// file, not a new one of the name.
			out = append(out, treeChange{name, treePut})
		default:
			out = append(out, treeChange{name, treeMode})
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	err = filepath.WalkDir(kept, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == kept {
			return err
		}
		rel, err := filepath.Rel(kept, p)
		if err != nil {
			return err
		}
		name := filepath.ToSlash(rel)
		fi, err := os.Lstat(filepath.Join(fresh, rel))
		switch {
		case err == nil:
			// An entry of another type is replaced as a whole by its own change above.
			if d.IsDir() && !fi.IsDir() {
				return fs.SkipDir
			}
			return nil
		case !errors.Is(err, fs.ErrNotExist):
			return err
		}
		if d.IsDir() && strings.HasPrefix(ntsMarkInRelease, name+"/") {
			return nil
		}
		if name == ntsMarkInRelease && d.Type().IsRegular() {
			return nil
		}
		out = append(out, treeChange{name, treeRemove})
		if d.IsDir() {
			return fs.SkipDir
		}
		return nil
	})
	return out, err
}

// sameAttrs compares the mode and the owner with those of the fresh entry, which this process has just made as the release has to be.
func sameAttrs(have, want os.FileInfo) bool {
	if have.Mode().Perm() != want.Mode().Perm() {
		return false
	}
	hu, hg, hok := ownerOf(have)
	wu, wg, wok := ownerOf(want)
	return hok == wok && hu == wu && hg == wg
}

// othersCouldWrite says that a kept file was not closed to everyone but its rightful owner, who is the one that made the fresh copy.
func othersCouldWrite(have, want os.FileInfo) bool {
	hu, _, hok := ownerOf(have)
	wu, _, wok := ownerOf(want)
	return hok && wok && hu != wu || have.Mode().Perm()&^want.Mode().Perm()&0o022 != 0
}

// closeTree gives every directory that stays the owner and mode of its fresh one, parents first and before any file is compared. Whoever else
// could write a directory could swap a file in it after it was found right, or a directory below it for a link before its mode is set. Each
// keeps its inode, so no container has to be made again. The directory of chrony's mark and the mark, which no release carries, are closed
// with the rest: a release with either writable is refused as a rollback target (VerifyKept).
func closeTree(fresh, kept string) error {
	err := filepath.WalkDir(fresh, func(p string, d fs.DirEntry, err error) error {
		if err != nil || p == fresh || !d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(fresh, p)
		if err != nil {
			return err
		}
		to := filepath.Join(kept, rel)
		have, err := os.Lstat(to)
		switch {
		case errors.Is(err, fs.ErrNotExist) || err == nil && !have.IsDir():
			return fs.SkipDir // made again as a whole by applyTree
		case err != nil:
			return err
		}
		return copyAttrs(p, to)
	})
	if err != nil {
		return err
	}
	made, err := os.Lstat(fresh)
	if err != nil {
		return err
	}
	// Parents first, and nothing below an entry that is not what is expected: a link there would lead a chmod out of the release.
	for _, m := range []struct {
		rel  string
		dir  bool
		mode os.FileMode
	}{{"deploy", true, 0o755}, {"deploy/chrony", true, 0o755}, {path.Dir(ntsMarkInRelease), true, 0o755}, {ntsMarkInRelease, false, 0o644}} {
		to := filepath.Join(kept, filepath.FromSlash(m.rel))
		have, err := os.Lstat(to)
		if errors.Is(err, fs.ErrNotExist) {
			break
		}
		if err != nil {
			return err
		}
		// Anything else of that name is not the mark's, and applyTree replaces or removes it.
		if m.dir && !have.IsDir() || !m.dir && !have.Mode().IsRegular() {
			break
		}
		if err := setAttrs(to, made, m.mode); err != nil {
			return err
		}
	}
	return nil
}

// ownDir makes sure of a directory above a release: the tool's own user, which on a host is root, and no write for group or others. Whoever
// can write one of them can rename what is below it, or point `current` elsewhere, and root runs the scripts found there. A mode that only
// closes the directory further is left as it is.
func ownDir(dir string) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	li, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	// A link of root's own is how a tree is put on another disk. Anyone else's was put there to be followed.
	if li.Mode()&fs.ModeSymlink != 0 {
		// The text never asks for a removal: the releases, the one in use too, are reached through the link.
		if uid, _, ok := ownerOf(li); ok && uid != os.Geteuid() {
			return fmt.Errorf("%s is a link that belongs to uid %d: if it leads to where you put the panel, run `chown -h root:root %s` and run the command again. Do not remove it: the panel in use is behind it", dir, uid, dir)
		}
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if uid, _, ok := ownerOf(fi); ok && uid != os.Geteuid() {
		if err := os.Chown(dir, os.Geteuid(), os.Getegid()); err != nil {
			return err
		}
		// Read again: its owner could change the mode until this moment.
		if fi, err = os.Stat(dir); err != nil {
			return err
		}
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return os.Chmod(dir, fi.Mode()&^0o022)
	}
	return nil
}

func sameBytes(a, b string) (bool, error) {
	var sums [2]string
	for i, p := range []string{a, b} {
		f, err := os.Open(p)
		if err != nil {
			return false, err
		}
		sums[i], err = hashFile(f) // streamed: an image archive is hundreds of megabytes
		f.Close()
		if err != nil {
			return false, err
		}
	}
	return sums[0] == sums[1], nil
}

// applyTree does the changes of planTree. Each file changes by one rename, so a run cut at any point leaves every file whole, old or new,
// and the next run does what is left.
func applyTree(fresh, kept string, changes []treeChange) error {
	for _, c := range changes {
		from, to := filepath.Join(fresh, filepath.FromSlash(c.rel)), filepath.Join(kept, filepath.FromSlash(c.rel))
		switch c.action {
		case treeRemove:
			if err := os.RemoveAll(to); err != nil {
				return err
			}
		case treeMkdir:
			if err := os.RemoveAll(to); err != nil {
				return err
			}
			if err := os.Mkdir(to, 0o755); err != nil {
				return err
			}
			if err := copyAttrs(from, to); err != nil {
				return err
			}
		case treePut:
			// A directory under the name of a file is what Docker leaves for a mount whose source was missing; no rename replaces it.
			if fi, err := os.Lstat(to); err == nil && fi.IsDir() {
				if err := os.RemoveAll(to); err != nil {
					return err
				}
			}
			if err := os.Rename(from, to); err != nil {
				return err
			}
		case treeMode:
			if err := copyAttrs(from, to); err != nil {
				return err
			}
		}
	}
	return nil
}

func copyAttrs(from, to string) error {
	want, err := os.Lstat(from)
	if err != nil {
		return err
	}
	return setAttrs(to, want, want.Mode().Perm())
}

// setAttrs gives `to`, which is no link, the owner of want and the mode.
func setAttrs(to string, want os.FileInfo, mode os.FileMode) error {
	uid, gid, ok := ownerOf(want)
	have, err := os.Lstat(to)
	if err != nil {
		return err
	}
	// The owner before the mode: another owner could put the mode back between the two.
	if hu, hg, hok := ownerOf(have); ok && hok && (hu != uid || hg != gid) {
		if err := os.Lchown(to, uid, gid); err != nil {
			return err
		}
	}
	return os.Chmod(to, mode)
}

// servicesToRemount names the services that hold a mount one of the changes reaches. A change of mode alone reaches none: the file or
// directory a container holds is the same one.
func servicesToRemount(changes []treeChange) []string {
	within := func(child, parent string) bool { return child == parent || strings.HasPrefix(child, parent+"/") }
	var out []string
	for _, c := range changes {
		if c.action == treeMode {
			continue
		}
		rel := path.Clean(c.rel)
		for _, m := range releaseMounts() {
			if within(rel, m.Path) || within(m.Path, rel) {
				out = append(out, m.Services...)
			}
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// remountOwedFile holds, one name a line, the services that still bind a file of the release that has been replaced.
const remountOwedFile = "remount-owed"

// readRemountOwed returns the debt. Only a name of releaseMounts is taken, so nothing else in the file reaches a command line.
func readRemountOwed(stateDir string) []string {
	b, err := readCapped(filepath.Join(stateDir, remountOwedFile), 4<<10)
	if err != nil {
		return nil
	}
	var out []string
	for _, f := range strings.Fields(string(b)) {
		if slices.Contains(releaseMountServices(), f) {
			out = append(out, f)
		}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// oweRemount adds services to the debt, before the files change: a run cut between the two still makes the containers again.
func oweRemount(stateDir string, services []string) error {
	if len(services) == 0 {
		return nil
	}
	all := append(readRemountOwed(stateDir), services...)
	slices.Sort(all)
	all = slices.Compact(all)
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		return err
	}
	return WriteAtomic(stateDir, remountOwedFile, []byte(strings.Join(all, "\n")+"\n"), 0o644, nil)
}

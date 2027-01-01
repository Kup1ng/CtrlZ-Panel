package hostops

// The copy of the host files (P7 panel conversion 4.1): before the takeover writes, replaces or removes a file of the host, the file
// is copied to /var/lib/ctrlz-host/adopt/files with its owner and mode, and the state of each unit is noted. The way back reads
// manifest.json and puts everything back. The copy is made as files.tmp, flushed and renamed: a directory files is always whole, and
// no files means that no host file was changed. No secret is copied: the secrets of the old tree stay where they are.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

const (
	adoptFilesDir     = "files"
	adoptManifestName = "manifest.json"
	// adoptRenewTimer is the timer of the hand-installed certificate script. The run stops it, and both ends start it again.
	adoptRenewTimer = "ctrlz-acme-renew.timer"
	// adoptFileCap bounds a host file, which is configuration or a short script. The host tool is the one program among the kept
	// places and has a limit of its own (adoptCapOf).
	adoptFileCap = 4 << 20
	// adoptManifestCap bounds manifest.json both ways: the way back must be able to read what the window wrote.
	adoptManifestCap = 1 << 20
)

// adoptCapOf is the limit of the kept file at path: the copy, the way back and `check` ask it, so that none of them refuses at night
// what another of them took. tool is the host tool, a static Go program far over the limit of the other files, which an operator has
// at its place already when he took it out of FILE to run `adopt` with it.
func adoptCapOf(tool, path string) int64 {
	if path == tool {
		return adoptToolCap
	}
	return adoptFileCap
}

// adoptManifest is manifest.json of the copy.
type adoptManifest struct {
	Run     string           `json:"run"`
	Entries []adoptFileEntry `json:"entries"`
	// Units are the states of the units that the run stops or replaces, as they were before it.
	Units []adoptUnitState `json:"units"`
	// UnitFiles are the unit files of ctrlz that were there: the way back removes those that are not on this list.
	UnitFiles []string `json:"unit_files"`
}

type adoptFileEntry struct {
	Path string `json:"path"`
	// Kind is file, dir, link or absent.
	Kind string `json:"kind"`
	Mode uint32 `json:"mode,omitempty"`
	UID  int    `json:"uid"`
	GID  int    `json:"gid"`
	// Target is that of a link, Copy the name of the file's bytes beside manifest.json.
	Target string `json:"target,omitempty"`
	Copy   string `json:"copy,omitempty"`
}

type adoptUnitState struct {
	Name    string `json:"name"`
	Enabled string `json:"enabled"`
	Active  string `json:"active"`
}

// adoptNodeFile is the first node file of the takeover. Its directory belongs to the worker of the release, which is why the way back
// handles it apart from the other places.
func adoptNodeFile(h InstallPaths) string {
	return filepath.Join(h.Srv, "hostfw", hostfw.FileName)
}

// adoptKeptPaths are the places of 4.1: those the takeover writes, replaces or removes. The later ones are new in the release
// layout and are noted so that the way back can tell them from a file that was there before.
func adoptKeptPaths(h InstallPaths, p AdoptHostPaths) (paths, globs []string) {
	paths = []string{
		filepath.Join(h.Etc, "firewall.nft"),
		filepath.Dir(h.HostTool.FallbackFile),
		filepath.Join(filepath.Dir(h.HostTool.Tool), "ctrlz-firewall-check"),
		filepath.Join(h.HostTool.SystemdDir, "docker.service.d", "ctrlz-firewall.conf"),
		filepath.Join(h.HostTool.SystemdDir, "chrony.service.d"),
		p.DaemonJSON,
		h.Firewall.NftablesConf,
		p.ChronyConf,
		p.ChronyDir,

		filepath.Join(h.Etc, "firewall.conf"),
		filepath.Join(h.Etc, inputsFile),
		filepath.Join(h.Etc, "compose.env"),
		h.RootSymlnk,
		filepath.Join(h.Trust, trust.VersionsFile),
		adoptNodeFile(h),
		filepath.Join(h.HostTool.StateDir, unitsFile),
		h.HostTool.Tool,
		filepath.Join(p.Opt, "current"),
	}
	globs = []string{
		filepath.Join(h.Firewall.StateDir, "firewall.*"),
		filepath.Join(h.HostTool.SystemdDir, "ctrlz-firewall*"),
	}
	return paths, globs
}

// adoptKeptList is every place that the copy takes: the fixed ones and what the patterns find, each once.
func adoptKeptList(h InstallPaths, p AdoptHostPaths) ([]string, error) {
	paths, globs := adoptKeptPaths(h, p)
	for _, g := range globs {
		found, err := filepath.Glob(g)
		if err != nil {
			return nil, err
		}
		paths = append(paths, found...)
	}
	slices.Sort(paths)
	return slices.Compact(paths), nil
}

func adoptMarshalManifest(m adoptManifest) ([]byte, error) {
	b, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return nil, err
	}
	if len(b) > adoptManifestCap {
		return nil, fmt.Errorf("the list of the copied host files is over %d MiB: a directory among them holds too much", adoptManifestCap>>20)
	}
	return b, nil
}

// hostFiles asks, while somebody is awake, what the copy of the window will ask (4.1): every kept place, read by the code that copies
// it, with nothing written. A file over its limit, or a FIFO where a file is expected, would otherwise be met first after `start`.
func (c *adoptRun) hostFiles() {
	paths, err := adoptKeptList(c.env.Host, c.p)
	if err != nil {
		c.r.refuse(AdoptHostFile, "the places of the host files were not listed: "+err.Error())
		return
	}
	k := &adoptKeeper{tool: c.env.Host.HostTool.Tool}
	for _, p := range paths {
		if err := k.keep(p); err != nil {
			c.r.refuse(AdoptHostFile, "the window could not copy "+p+": "+err.Error())
		}
	}
	if _, err := adoptMarshalManifest(k.m); err != nil {
		c.r.refuse(AdoptHostFile, err.Error())
	}
}

// keepHostFiles makes the copy of 4.1. A files directory that an earlier run left is removed first: no run is open before this one,
// so it is of no use, and a way back must never put an old copy back.
func keepHostFiles(ctx context.Context, env AdoptWindowEnv, run string) error {
	work := env.Guard.Work
	final, tmp := filepath.Join(work, adoptFilesDir), filepath.Join(work, adoptFilesDir+".tmp")
	for _, d := range []string{tmp, final} {
		if err := os.RemoveAll(d); err != nil {
			return fmt.Errorf("removing an earlier copy of the host files: %w", err)
		}
	}
	if err := os.MkdirAll(tmp, 0o700); err != nil {
		return err
	}
	k := &adoptKeeper{dir: tmp, tool: env.Host.HostTool.Tool, m: adoptManifest{Run: run}}
	paths, err := adoptKeptList(env.Host, env.Paths)
	if err != nil {
		return err
	}
	for _, p := range paths {
		if err := k.keep(p); err != nil {
			return fmt.Errorf("copying %s: %w", p, err)
		}
	}
	names, err := adoptUnitFiles(env.Host.HostTool.SystemdDir)
	if err != nil {
		return err
	}
	k.m.UnitFiles = names
	units := []string{adoptRenewTimer, "nftables.service"}
	for _, n := range names {
		if base := filepath.Base(n); strings.HasPrefix(base, "ctrlz-firewall") && !strings.HasPrefix(n, "docker.service.d/") {
			units = append(units, base)
		}
	}
	slices.Sort(units)
	for _, u := range slices.Compact(units) {
		st, err := adoptUnit(ctx, env.Run, u)
		if err != nil {
			return err
		}
		k.m.Units = append(k.m.Units, st)
	}
	b, err := adoptMarshalManifest(k.m)
	if err != nil {
		return err
	}
	if err := WriteAtomic(tmp, adoptManifestName, b, 0o600, nil); err != nil {
		return err
	}
	if err := flushDir(tmp); err != nil {
		return err
	}
	if err := os.Rename(tmp, final); err != nil {
		return err
	}
	return flushDir(work)
}

type adoptKeeper struct {
	// dir is where the bytes go. Empty writes nothing, which is how `check` asks whether the copy could be made.
	dir  string
	tool string
	m    adoptManifest
	next int
}

// keep notes path and, for a file, copies its bytes. A directory is walked; anything that is neither a file, a directory nor a link
// is refused, because the way back could not make it again.
func (k *adoptKeeper) keep(path string) error {
	fi, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		k.m.Entries = append(k.m.Entries, adoptFileEntry{Path: path, Kind: "absent"})
		return nil
	}
	if err != nil {
		return err
	}
	e := adoptFileEntry{Path: path, Mode: uint32(fi.Mode().Perm())}
	if fi.Mode()&os.ModeSetgid != 0 {
		e.Mode |= 0o2000
	}
	e.UID, e.GID, _ = ownerOf(fi)
	switch {
	case fi.Mode()&os.ModeSymlink != 0:
		e.Kind = "link"
		if e.Target, err = os.Readlink(path); err != nil {
			return err
		}
	case fi.IsDir():
		e.Kind = "dir"
		k.m.Entries = append(k.m.Entries, e)
		ents, err := os.ReadDir(path)
		if err != nil {
			return err
		}
		for _, c := range ents {
			if err := k.keep(filepath.Join(path, c.Name())); err != nil {
				return err
			}
		}
		return nil
	case fi.Mode().IsRegular():
		limit := adoptCapOf(k.tool, path)
		b, err := readCapped(path, limit)
		if err != nil {
			return fmt.Errorf("reading %s (limit %d MiB): %w", path, limit>>20, err)
		}
		k.next++
		e.Kind, e.Copy = "file", strconv.Itoa(k.next)
		if k.dir != "" {
			if err := WriteAtomic(k.dir, e.Copy, b, 0o600, nil); err != nil {
				return err
			}
		}
	default:
		// Never opened: an open of a FIFO would wait for a writer.
		return fmt.Errorf("%s is no file, directory or link", path)
	}
	k.m.Entries = append(k.m.Entries, e)
	return nil
}

// adoptUnitFiles are the unit files of ctrlz below the directory of the units, as slash paths.
func adoptUnitFiles(dir string) ([]string, error) {
	var out []string
	for _, sub := range []string{"", "docker.service.d"} {
		ents, err := os.ReadDir(filepath.Join(dir, sub))
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		for _, e := range ents {
			if !e.IsDir() && strings.HasPrefix(e.Name(), "ctrlz-") {
				name := e.Name()
				if sub != "" {
					name = sub + "/" + name
				}
				out = append(out, name)
			}
		}
	}
	return out, nil
}

// adoptUnit reads how a unit stands. `is-enabled` ends non-zero for every answer but enabled, so its words are taken whatever the
// exit; a unit that is not there gives none.
func adoptUnit(ctx context.Context, run Runner, unit string) (adoptUnitState, error) {
	st := adoptUnitState{Name: unit, Enabled: "not-found"}
	out, _ := run.Run(ctx, "systemctl", "is-enabled", unit)
	if word := strings.TrimSpace(string(out)); word != "" {
		st.Enabled = word
	}
	out, err := run.Run(ctx, "systemctl", "show", unit, "--property=ActiveState")
	if err != nil {
		return st, fmt.Errorf("the state of %s was not read: %w", unit, err)
	}
	st.Active = unitProperties(out)["ActiveState"]
	return st, nil
}

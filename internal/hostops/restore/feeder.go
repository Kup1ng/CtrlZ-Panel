package restore

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"filippo.io/age"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/seal"
)

// scripts holds fetch.sh. An embed.FS is read-only, where a []byte variable would be package-level mutable state.
//
//go:embed fetch.sh
var scripts embed.FS

// FetchScript is fetch.sh, the restore_command of the recovery container.
func FetchScript() []byte {
	b, err := scripts.ReadFile("fetch.sh")
	if err != nil {
		panic("restore: embedded fetch.sh: " + err.Error()) // the embed directive fails the build when the file is missing
	}
	return b
}

// Prefetch is how many segments after the requested one the feeder decrypts ahead (D31). The tmpfs holds that many segments and a
// few behind, so a restore of a 30 GiB WAL range needs under 2 GiB of memory.
const Prefetch = 64

// Feeder is the host side of restore_command. The identity stays in this process: it decrypts a WAL file into the tmpfs the container
// reads and deletes what recovery has replayed, and nothing of the key is in a file or in the container (9.6 step 5).
type Feeder struct {
	Repo       string
	Dir        string // host path of the tmpfs: req/ and out/ below it
	Lines      []catalog.Line
	Identities []age.Identity
	// Poll is the pause between looks at req/.
	Poll time.Duration
	// Owner is the user id the decrypted files are given to, the postgres user of the container, whose restore_command reads them. The
	// feeder runs as root, and a file of mode 0600 that root made is unreadable there. 0 or less leaves them as made.
	Owner int

	index map[string]catalog.Line // plain name to its line
	order map[int][]string        // timeline to the segment names in order
	pos   map[string]int          // segment name to its place in order
}

// maxWAL bounds one decrypted file: a segment is 16 MiB by default and at most 1 GiB.
const maxWAL = 1 << 30

func (f *Feeder) prepare() {
	if f.index != nil {
		return
	}
	f.index, f.order, f.pos = map[string]catalog.Line{}, map[int][]string{}, map[string]int{}
	for _, l := range f.Lines {
		if l.Kind != catalog.KindWAL {
			continue
		}
		n := catalog.PlainWALName(l.Name)
		f.index[n] = l
		if catalog.IsSegment(l.Name) {
			f.order[l.Timeline] = append(f.order[l.Timeline], n)
		}
	}
	for tl, names := range f.order {
		sort.Strings(names) // a segment name sorts as its position does within a timeline
		for i, n := range names {
			f.pos[n] = i
		}
		f.order[tl] = names
	}
}

// Step serves the requests that are waiting and returns how many it answered.
func (f *Feeder) Step(ctx context.Context) (int, error) {
	f.prepare()
	req, out := filepath.Join(f.Dir, "req"), filepath.Join(f.Dir, "out")
	ents, err := os.ReadDir(req)
	if err != nil {
		return 0, err
	}
	n := 0
	for _, e := range ents {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		name := e.Name()
		if !e.Type().IsRegular() || !catalog.ObjectNameOK(catalog.KindWAL, name+".zst.age") {
			// Not a name the repository can hold: the container asked for something recovery never asks for. Answer none, delete.
			if validOutName(name) {
				_ = touch(filepath.Join(out, name+".none"))
			}
			_ = os.Remove(filepath.Join(req, name))
			continue
		}
		l, ok := f.index[name]
		if !ok {
			if err := touch(filepath.Join(out, name+".none")); err != nil {
				return n, err
			}
		} else {
			if err := f.publish(out, name, l); err != nil {
				return n, err
			}
			f.ahead(out, name)
			f.sweep(out, name)
		}
		if err := os.Remove(filepath.Join(req, name)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return n, err
		}
		n++
	}
	return n, nil
}

func validOutName(n string) bool {
	if n == "" || len(n) > 64 {
		return false
	}
	for _, c := range n {
		if !(c >= '0' && c <= '9' || c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c == '.') {
			return false
		}
	}
	return n[0] != '.'
}

// publish decrypts one object into out/, through a temporary name, after its hashes match the catalog line: the ciphertext's, which
// the line signed, and the plain content's, which a WAL line records. A file that does not match is never published, and the error
// stops the restore: recovery would otherwise wait on it.
func (f *Feeder) publish(out, name string, l catalog.Line) error {
	final := filepath.Join(out, name)
	if _, err := os.Lstat(final); err == nil {
		return nil
	}
	src, err := os.Open(filepath.Join(f.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
	if err != nil {
		return err
	}
	defer src.Close()
	tmp := filepath.Join(out, "."+name+".tmp")
	dst, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = os.Remove(tmp)
		dst, err = os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
	}
	res, err := seal.Open(dst, src, f.Identities, maxWAL)
	cerr := dst.Close()
	if err == nil {
		err = cerr
	}
	if err == nil && (res.CipherSHA256 != l.SHA256 || res.PlainSHA256 != l.Plain) {
		err = fmt.Errorf("restore: %s does not match its line", name)
	}
	if err == nil && f.Owner > 0 {
		err = os.Chown(tmp, f.Owner, f.Owner)
	}
	if err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return os.Rename(tmp, final)
}

// ahead decrypts the next Prefetch segments of the same timeline.
func (f *Feeder) ahead(out, name string) {
	l := f.index[name]
	i, ok := f.pos[name]
	if !ok {
		return
	}
	names := f.order[l.Timeline]
	for j := i + 1; j < len(names) && j <= i+Prefetch; j++ {
		if err := f.publish(out, names[j], f.index[names[j]]); err != nil {
			return // the request for that file, when it comes, reports the error
		}
	}
}

// sweep deletes the segments of the timeline that recovery has replayed: two behind the one it asked for are kept, since recovery may
// read the previous one again.
func (f *Feeder) sweep(out, name string) {
	l := f.index[name]
	i, ok := f.pos[name]
	if !ok {
		return
	}
	names := f.order[l.Timeline]
	for j := 0; j < i-2 && j < len(names); j++ {
		_ = os.Remove(filepath.Join(out, names[j]))
	}
}

// Serve answers requests until the context ends.
func (f *Feeder) Serve(ctx context.Context) error {
	poll := f.Poll
	if poll <= 0 {
		poll = 200 * time.Millisecond
	}
	for {
		if _, err := f.Step(ctx); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(poll):
		}
	}
}

// touch makes an empty file and leaves one that is there. It never opens an existing file, which could be a link or a device.
func touch(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

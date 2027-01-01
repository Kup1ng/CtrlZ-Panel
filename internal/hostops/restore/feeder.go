package restore

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"time"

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
	Identities seal.Identities
	// Poll is the pause between looks at req/.
	Poll time.Duration
	// Owner is the user id the decrypted files are given to, the postgres user of the container, whose restore_command reads them. The
	// feeder runs as root, and a file of mode 0600 that root made is unreadable there. 0 or less leaves them as made.
	Owner int
	// Plan is the recovery being fed. It says what may be answered for a file whose line is there and whose object is gone (absent). The
	// zero Plan lets nothing be missing.
	Plan Plan

	// lost are the segments answered `.none` although the catalog names them, which a failed recovery is told.
	lost []string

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

// feedRoots opens the feed through os.Root. The host is root, the container is hostile once the restored database is, and req/ is
// written by the container: a symlink it plants must never lead this process outside the feed (to delete or chown a file of the host,
// P7A5-r2-6). The feed root itself is root-owned (host-backup.sh feed-create), so the container cannot swap req/ or out/ for a link;
// os.Root refuses a link that leaves the tree whatever it does inside req/.
type feedRoots struct{ req, out *os.Root }

func (r feedRoots) close() { _ = r.req.Close(); _ = r.out.Close() }

func openFeed(dir string) (feedRoots, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return feedRoots{}, err
	}
	defer root.Close()
	req, err := root.OpenRoot("req")
	if err != nil {
		return feedRoots{}, err
	}
	out, err := root.OpenRoot("out")
	if err != nil {
		_ = req.Close()
		return feedRoots{}, err
	}
	return feedRoots{req: req, out: out}, nil
}

// readNames lists a directory through its root, in name order. It opens with OpenFile and not Open: the keyring lint reads a selector
// named Open on a type it cannot resolve as a possible use of the keyring.
func readNames(r *os.Root) ([]os.DirEntry, error) {
	d, err := r.OpenFile(".", os.O_RDONLY, 0)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	ents, err := d.ReadDir(-1)
	if err != nil {
		return nil, err
	}
	sort.Slice(ents, func(i, j int) bool { return ents[i].Name() < ents[j].Name() })
	return ents, nil
}

// Step serves the requests that are waiting and returns how many it answered.
func (f *Feeder) Step(ctx context.Context) (int, error) {
	f.prepare()
	fr, err := openFeed(f.Dir)
	if err != nil {
		return 0, err
	}
	defer fr.close()
	ents, err := readNames(fr.req)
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
				_ = touchIn(fr.out, name+".none")
			}
			_ = fr.req.Remove(name)
			continue
		}
		l, ok := f.index[name]
		if !ok {
			if err := touchIn(fr.out, name+".none"); err != nil {
				return n, err
			}
		} else {
			switch err := f.publish(fr.out, name, l); {
			case errors.Is(err, errNoObject):
				if err := f.absent(fr.out, name, l, err); err != nil {
					return n, err
				}
			case err != nil:
				return n, err
			default:
				f.ahead(fr.out, name)
				f.sweep(fr.out, name)
			}
		}
		if err := fr.req.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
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

// errNoObject is a line whose object is not in the repository.
var errNoObject = errors.New("restore: the repository does not hold the object of a line")

// absent answers a request for a file that the catalog names and the repository does not hold. Such lines are ordinary: the WAL after a
// Friday base ages away while its lines stay in the signed chain, as do old history files on the off-site machine (9.5), and PostgreSQL
// asks for more than it needs: it reads ahead of the record it replays, also past the end of the base that a point restore stops at. What
// may be answered depends on whether the recovery can still end right without the file. Where it cannot, the run stops here, loudly.
func (f *Feeder) absent(out *os.Root, name string, l catalog.Line, cause error) error {
	p := f.Plan
	switch tl, _ := catalog.WALTimeline(l.Name); {
	case p.Timeline == 0: // no plan says what recovery reads
	case catalog.IsHistory(l.Name) && tl <= p.Base.Timeline:
		// pg_basebackup put this file into the base's own pg_wal, which PostgreSQL reads when the archive has none.
		return touchIn(out, name+".none")
	case catalog.IsHistory(l.Name) && tl > p.Timeline:
		// Above the target PostgreSQL asks only which timeline numbers are taken, and reads nothing of the file. `.none` would give the
		// restore a number that an earlier one used, whose history and segments the catalog already names.
		return f.put(out, name, func(io.Writer) error { return nil })
	case catalog.IsSegment(l.Name) && (p.Point || !p.Target.IsZero()) && !slices.Contains(p.Needed, name):
		// Past what step 1 proved the recovery reads. It has a target, so PostgreSQL refuses to end before reaching it ("recovery ended
		// before configured recovery target was reached"): a file that was needed after all fails the restore and shortens nothing. A
		// recovery to the end of the WAL has no such refusal, so there every file that is asked for must be there.
		if !slices.Contains(f.lost, name) { // PostgreSQL asks for one again
			f.lost = append(f.lost, name)
		}
		return touchIn(out, name+".none")
	}
	return fmt.Errorf("%w (%s, which this recovery needs): %w", ErrMissingWAL, name, cause)
}

// publish decrypts one object into out/, through a temporary name, after its hashes match the catalog line: the ciphertext's, which
// the line signed, and the plain content's, which a WAL line records. A file that does not match is never published, and the error
// stops the restore: recovery would otherwise wait on it. out/ is root-owned and the container cannot write it, so the temporary name
// is ours alone; the owner is set on the open file, never by path.
func (f *Feeder) publish(out *os.Root, name string, l catalog.Line) error {
	if _, err := out.Lstat(name); err == nil {
		return nil
	}
	src, err := os.Open(filepath.Join(f.Repo, filepath.FromSlash(catalog.ObjectPath(l))))
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%w: %w", errNoObject, err)
	}
	if err != nil {
		return err
	}
	defer src.Close()
	return f.put(out, name, func(dst io.Writer) error {
		res, err := seal.Open(dst, src, f.Identities, maxWAL)
		if err == nil && (res.CipherSHA256 != l.SHA256 || res.PlainSHA256 != l.Plain) {
			err = fmt.Errorf("restore: %s does not match its line", name)
		}
		return err
	})
}

// put makes out/name from what fill writes, owned by the user of the container. Nothing appears under the name when fill fails.
func (f *Feeder) put(out *os.Root, name string, fill func(io.Writer) error) error {
	tmp := "." + name + ".tmp"
	dst, err := out.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		_ = out.Remove(tmp) // a temporary file of an earlier try that was killed
		dst, err = out.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
	}
	err = fill(dst)
	if err == nil && f.Owner > 0 {
		err = dst.Chown(f.Owner, f.Owner)
	}
	if cerr := dst.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = out.Remove(tmp)
		return err
	}
	return out.Rename(tmp, name)
}

// ahead decrypts the next Prefetch segments of the same timeline.
func (f *Feeder) ahead(out *os.Root, name string) {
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
func (f *Feeder) sweep(out *os.Root, name string) {
	l := f.index[name]
	i, ok := f.pos[name]
	if !ok {
		return
	}
	names := f.order[l.Timeline]
	for j := 0; j < i-2 && j < len(names); j++ {
		_ = out.Remove(names[j])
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

// touchIn makes an empty file in a root and leaves one that is there. It never opens an existing file, which could be a link or a device.
func touchIn(r *os.Root, name string) error {
	f, err := r.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

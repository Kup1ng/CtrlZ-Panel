package geoip

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"sync/atomic"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"

	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
)

// Defaults of 10.3: the directory is looked at every 60 s, and a reader that a new file replaced is
// closed 60 s after, so a lookup that began on it has long finished.
const (
	DefaultInterval   = 60 * time.Second
	DefaultCloseDelay = 60 * time.Second
)

// failure is why a pass changed nothing, a closed set for the log.
type failure string

const (
	failActive failure = "active" // active.json missing or not three hashes
	failOpen   failure = "open"   // a named file would not open, or is of the wrong kind
	failNone   failure = "none"
)

// Valid reports membership.
func (f failure) Valid() bool {
	switch f {
	case failActive, failOpen, failNone:
		return true
	}
	return false
}

// Options of a Service. Only Dir is required.
type Options struct {
	// Dir is /srv/ctrlz/geoip, which the worker writes and this process reads.
	Dir string
	// Interval is the time between two looks at active.json; zero is DefaultInterval.
	Interval time.Duration
	// CloseDelay is how long a replaced reader stays open; zero is DefaultCloseDelay.
	CloseDelay time.Duration
	// Log says that a pass failed, once for each change of the reason. Nil says nothing.
	Log *slog.Logger
	// Retire closes c after d. The default is a safego.After timer; a test replaces it so that it
	// can close at once. It takes a Closer and not a function, so no callback is handed to code
	// that might run it on a goroutine of its own (rule goroutine-recover).
	Retire func(d time.Duration, c io.Closer)
}

// source is one open file and the hash it was opened under.
type source struct {
	hash string
	r    *Mapped
}

func (s *source) reader() *maxminddb.Reader {
	if s == nil {
		return nil
	}
	return s.r.Reader
}

// snapshot is what lookups read: three optional files and the names of the ASN file's networks.
// A snapshot is never changed after it is stored, so a lookup needs no lock.
type snapshot struct {
	city, country, asn *source
	names              *Names
	namesFor           string // hash of the ASN file the names were made for
}

func (s *snapshot) src(k Kind) *source {
	if s == nil {
		return nil
	}
	switch k {
	case KindCity:
		return s.city
	case KindCountry:
		return s.country
	case KindASN:
		return s.asn
	}
	return nil
}

// Service answers lookups from the files of active.json and follows them as they change. It
// holds no mutex: the snapshot is one atomic pointer, and a pass runs one at a time by a flag.
type Service struct {
	opt      Options
	cur      atomic.Pointer[snapshot]
	busy     atomic.Bool
	closed   atomic.Bool
	lastFail atomic.Pointer[failure]
}

// New returns a Service and runs its first pass, so a process that starts with the files in place
// answers from the first request. A failed pass is not an error: the service answers empty values until a
// later pass succeeds, because a page without a city is better than no page.
func New(opt Options) *Service {
	if opt.Interval <= 0 {
		opt.Interval = DefaultInterval
	}
	if opt.CloseDelay <= 0 {
		opt.CloseDelay = DefaultCloseDelay
	}
	s := &Service{opt: opt}
	s.Reload()
	return s
}

// Run looks at the directory every interval until ctx is done. The caller starts it with
// safego.Go; each pass keeps its own panic so a bad file costs one pass.
func (s *Service) Run(ctx context.Context) {
	t := time.NewTicker(s.opt.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			func() {
				defer safego.Keep(s.opt.Log, unitReload)
				s.Reload()
			}()
		}
	}
}

// Lookup gives what the files say about a prefix (10.3). It never fails and never blocks on I/O.
func (s *Service) Lookup(p netip.Prefix) Info {
	cur := s.cur.Load()
	if cur == nil {
		return Info{}
	}
	return lookup(cur.city.reader(), cur.country.reader(), cur.asn.reader(), p)
}

// Size is the size in bytes of the open file of a kind, for the file table of the admin page, and 0 when that kind is not open.
func (s *Service) Size(k Kind) int64 {
	if src := s.cur.Load().src(k); src != nil {
		return src.r.size
	}
	return 0
}

// NetworkName is the organisation of an AS number, or the number when unknown (10.2).
func (s *Service) NetworkName(asn uint32) string {
	var n *Names
	if cur := s.cur.Load(); cur != nil {
		n = cur.names
	}
	return n.Name(asn)
}

// NetworkLookup is NetworkName that says whether the names file knew the number (10.2).
func (s *Service) NetworkLookup(asn uint32) (string, bool) {
	var n *Names
	if cur := s.cur.Load(); cur != nil {
		n = cur.names
	}
	return n.Lookup(asn)
}

// Reload reads active.json and opens what it names that is not open yet. The three files become
// active together (10.1): a pass that cannot do a step changes nothing, so a file that does not
// open, or an unreadable active.json, leaves all three readers in use. It reports whether the
// snapshot changed.
func (s *Service) Reload() (changed bool) {
	if s.closed.Load() || !s.busy.CompareAndSwap(false, true) {
		return false
	}
	defer s.busy.Store(false)
	var opened []*Mapped
	stored := false
	defer func() {
		if panicked := recover(); panicked != nil {
			// A reader that was opened and not yet stored is closed here, not left mapped.
			if !stored {
				closeAll(opened)
			}
			s.note(failOpen)
		}
	}()

	root, err := os.OpenRoot(s.opt.Dir)
	if err != nil {
		s.note(failActive)
		return false
	}
	defer root.Close()
	act, err := ReadActive(root)
	if err != nil {
		s.note(failActive)
		return false
	}

	old := s.cur.Load()
	next := &snapshot{}
	var retire []*Mapped
	for _, k := range []Kind{KindCity, KindCountry, KindASN} {
		want := act.Hash(k)
		have := old.src(k)
		got := have
		if have == nil || have.hash != want {
			rd, err := openMMDB(root, s.opt.Dir, FileName(k, want))
			if err == nil {
				err = typeOK(rd.Reader, k)
				if err != nil {
					_ = rd.Close()
				}
			}
			if err != nil {
				// What this pass opened was never stored, so no lookup has seen it: close it now.
				closeAll(opened)
				s.note(failOpen)
				return false
			}
			opened = append(opened, rd)
			got = &source{hash: want, r: rd}
			if have != nil {
				retire = append(retire, have.r)
			}
		}
		switch k {
		case KindCity:
			next.city = got
		case KindCountry:
			next.country = got
		case KindASN:
			next.asn = got
		}
	}
	next.names, next.namesFor = s.namesFor(root, old, next.asn)
	changed = old == nil || len(opened) > 0 || next.namesFor != old.namesFor
	if !changed {
		s.note(failNone)
		return false
	}
	// Close sets closed before it takes the snapshot away. A swap that fails means Close took it
	// (and retired the readers of the old set); a swap that succeeds and then sees closed means
	// Close may have run before it, when the snapshot it found was nil, so the pass takes its own
	// snapshot back and retires it. Either way no reader is left open for a service that is gone.
	if s.closed.Load() || !s.cur.CompareAndSwap(old, next) {
		closeAll(opened)
		return false
	}
	stored = true
	if s.closed.Load() {
		if s.cur.CompareAndSwap(next, nil) {
			s.retireSnapshot(next)
		}
		// The readers this pass replaced are in no snapshot Close can see: the one it took was
		// next. They are retired here, or they stay mapped.
		for _, r := range retire {
			s.later(r)
		}
		return false
	}
	for _, r := range retire {
		s.later(r)
	}
	s.note(failNone)
	return true
}

// closeAll closes readers nobody else can be using.
func closeAll(rs []*Mapped) {
	for _, r := range rs {
		_ = r.Close()
	}
}

// namesFor loads the names file of the ASN file in use, once for each ASN file. A names file that is
// missing or refused leaves no names, and the next pass tries again, because the importer writes
// it after the ASN file.
func (s *Service) namesFor(root *os.Root, old *snapshot, asn *source) (*Names, string) {
	if asn == nil {
		return nil, ""
	}
	if old != nil && old.namesFor == asn.hash && old.names != nil {
		return old.names, old.namesFor
	}
	b, err := readSmall(root, NamesFileName(asn.hash), MaxNameBytes)
	if err != nil {
		return nil, ""
	}
	n, err := LoadNames(bytes.NewReader(b))
	if err != nil {
		return nil, ""
	}
	return n, asn.hash
}

// later closes r after the close delay.
func (s *Service) later(r *Mapped) {
	if s.opt.Retire != nil {
		s.opt.Retire(s.opt.CloseDelay, r)
		return
	}
	safego.After(s.opt.Log, unitClose, s.opt.CloseDelay, func() { _ = r.Close() })
}

// note logs a failure when the reason changes, so a missing file is one line and not one a minute.
func (s *Service) note(f failure) {
	prev := s.lastFail.Swap(&f)
	if f == failNone || s.opt.Log == nil || (prev != nil && *prev == f) {
		return
	}
	s.opt.Log.Error("geoip pass failed", logattr.Enum("reason", f))
}

// retireSnapshot closes the readers of a snapshot after the close delay.
func (s *Service) retireSnapshot(sn *snapshot) {
	for _, k := range []Kind{KindCity, KindCountry, KindASN} {
		if src := sn.src(k); src != nil {
			s.later(src.r)
		}
	}
}

// Close makes every later lookup empty and closes the readers in use after the close delay, like
// a replaced one: a request that is inside Lookup when the service stops is reading a mapping, and
// unmapping it under that request would be a fault of the whole process.
func (s *Service) Close() {
	s.closed.Store(true)
	if old := s.cur.Swap(nil); old != nil {
		s.retireSnapshot(old)
	}
}

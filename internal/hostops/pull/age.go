package pull

import (
	"os"
	"path/filepath"
	"time"

	"crypto/sha256"
	"encoding/hex"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"io"
)

// What this machine keeps (9.5 step 3): ClickHouse objects 7 days, every other object 35 days, and an object goes only when two newer
// complete sets of its kind are here (for PostgreSQL, a base with its WAL).
const (
	keepClickHouse = 7 * 24 * time.Hour
	keepOther      = 35 * 24 * time.Hour
)

// ageOf is the age an object counts from: the earlier of its line's signed time and the time this machine first held it. A line
// with an old time given by a server that holds a stolen key cannot make anything younger, and one made old only ages a copy that is
// still protected by the two newer sets.
func ageOf(l catalog.Line, st state, now time.Time) time.Duration {
	t := lineTime(l, st)
	if fs, ok := st.FirstSeen[catalog.ObjectPath(l)]; ok {
		if ft, err := time.Parse(catalog.TimeLayout, fs); err == nil && ft.Before(t) {
			t = ft
		}
	}
	return now.Sub(t)
}

// lineTime is the time a line had when its object was first taken here; a line written later for the same object does not change it.
func lineTime(l catalog.Line, st state) time.Time {
	if s, ok := st.LineTime[catalog.ObjectPath(l)]; ok {
		if t, err := time.Parse(catalog.TimeLayout, s); err == nil {
			return t
		}
	}
	return l.At()
}

func keepFor(l catalog.Line) time.Duration {
	if l.Kind == catalog.KindClickHouse {
		return keepClickHouse
	}
	return keepOther
}

// expired reports whether an object is past its keep time: it is then neither fetched nor required.
func expired(l catalog.Line, st state, now time.Time) bool { return ageOf(l, st, now) > keepFor(l) }

// age deletes the local objects that are past their time and have two newer complete sets, and returns how many.
func (c Config) age(lines []catalog.Line, st state, now time.Time) (int, error) {
	present := func(l catalog.Line) bool {
		_, err := os.Lstat(filepath.Join(c.Dir, filepath.FromSlash(catalog.ObjectPath(l))))
		return err == nil
	}
	// The complete sets, by group: the three PostgreSQL kinds are judged against bases, ClickHouse and secrets against their own.
	sets := map[string][]time.Time{}
	for _, l := range lines {
		if !l.Kind.HasObject() || l.Kind == catalog.KindWAL || !present(l) {
			continue
		}
		sets[group(l.Kind)] = append(sets[group(l.Kind)], lineTime(l, st))
	}
	newer := func(l catalog.Line) int {
		n := 0
		for _, t := range sets[group(l.Kind)] {
			if t.After(lineTime(l, st)) {
				n++
			}
		}
		return n
	}
	deleted := 0
	for _, l := range lines {
		if !l.Kind.HasObject() || !present(l) || ageOf(l, st, now) <= keepFor(l) || newer(l) < 2 {
			continue
		}
		if err := os.Remove(filepath.Join(c.Dir, filepath.FromSlash(catalog.ObjectPath(l)))); err != nil {
			return deleted, err
		}
		deleted++
	}
	return deleted, nil
}

func group(k catalog.Kind) string {
	if k == catalog.KindBase || k == catalog.KindWAL {
		return "postgres"
	}
	return string(k)
}

func hashFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

package pull

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// ageRetired ages the copies that `--accept chain` moved aside to <dir>.<n> (9.5: "where objects only age"). A retired copy gets no new
// sets, so the rule of two newer complete sets would keep its last objects for ever; here an object goes when its keep time has
// passed, which is the only reason the copy is kept at all. Nothing is fetched into it and no catalog is read from the server. The
// time is the one recorded when the object was taken (lineTime), as in a live copy. It returns how many objects went.
func ageRetired(dir string, now time.Time) (int, error) {
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	ents, err := os.ReadDir(parent)
	if err != nil {
		return 0, err
	}
	re := regexp.MustCompile("^" + regexp.QuoteMeta(base) + `\.[0-9]{1,3}$`)
	deleted := 0
	for _, e := range ents {
		if !e.IsDir() || !re.MatchString(e.Name()) {
			continue
		}
		old := filepath.Join(parent, e.Name())
		st, err := loadState(old)
		if err != nil {
			return deleted, err
		}
		files, err := catalog.ReadFiles(old)
		if err != nil {
			return deleted, err
		}
		for _, f := range files {
			for _, text := range bytes.Split(f, []byte{'\n'}) {
				if len(text) == 0 {
					continue
				}
				l, err := catalog.ParseLine(text)
				if err != nil || !l.Kind.HasObject() || ageOf(l, st, now) <= keepFor(l) {
					continue
				}
				p := filepath.Join(old, filepath.FromSlash(catalog.ObjectPath(l)))
				if !strings.HasPrefix(p, old+string(filepath.Separator)) {
					continue
				}
				switch err := os.Remove(p); {
				case err == nil:
					deleted++
				case !errors.Is(err, fs.ErrNotExist):
					return deleted, err
				}
			}
		}
	}
	return deleted, nil
}

package pull

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// ageRetired ages the copies that `--accept chain` moved aside to <dir>.<n> (9.5: "where objects only age"). It is the aging of step 3,
// with no more and no less: an object goes when its keep time has passed and two newer complete sets of its kind remain in that copy, so
// the newest two sets stay however old they are. Without that, the last clean backups from before a compromise would be deleted 35 days
// after the owner rebuilt, whatever became of the new system (P7A5-r2-8). Nothing is fetched into a retired copy and no catalog is
// read from the server. The time is the one recorded when the object was taken (lineTime), as in a live copy. It returns how many
// objects went.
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
		var lines []catalog.Line
		for _, f := range files {
			for _, text := range bytes.Split(f, []byte{'\n'}) {
				if len(text) == 0 {
					continue
				}
				if l, err := catalog.ParseLine(text); err == nil {
					lines = append(lines, l)
				}
			}
		}
		n, err := ageDir(old, lines, st, now)
		deleted += n
		if err != nil {
			return deleted, err
		}
	}
	return deleted, nil
}

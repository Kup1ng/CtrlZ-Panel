package pull

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// AgeRetired is ageRetired for the server's own repository, whose earlier copies are the ones `backup init --new` moved aside (9.4). A server
// keeps no pull state, so an object counts from the time of its line.
func AgeRetired(dir string, now time.Time) (int, error) { return ageRetired(dir, now) }

// ageRetired ages the copies that `--accept chain` moved aside to <dir>.<n> (9.5: "where objects only age"). It is the aging of step 3,
// with no more and no less: an object goes when its keep time has passed and two newer complete sets of its kind remain in that copy, so
// the newest two sets stay however old they are. Without that, the last clean backups from before a compromise would be deleted 35 days
// after the owner rebuilt, whatever became of the new system (P7A5-r2-8). Nothing is fetched into a retired copy and no catalog is
// read from the server. The time is the one recorded when the object was taken (lineTime), as in a live copy. It returns how many
// objects went. A copy that does not read does not keep the others from ageing: its error is returned with theirs.
func ageRetired(dir string, now time.Time) (int, error) {
	olds, err := retiredDirs(dir)
	if err != nil {
		return 0, err
	}
	deleted := 0
	var errs []error
	for _, old := range olds {
		st, err := loadState(old)
		if err != nil {
			errs = append(errs, fmt.Errorf("pull: %s: %w", old, err))
			continue
		}
		lines, err := retiredLines(old)
		if err != nil {
			errs = append(errs, fmt.Errorf("pull: %s: %w", old, err))
			continue
		}
		n, err := ageDir(old, lines, st, now)
		deleted += n
		if err != nil {
			errs = append(errs, fmt.Errorf("pull: %s: %w", old, err))
		}
	}
	return deleted, errors.Join(errs...)
}

// Overdue returns the retired copies of dir that were set aside longer ago than the longest keep time. Their newest two sets never age out, and
// they hold what users may have erased since, so only a person ends them: the run that prints them says so (content/*/tech/backup.mdx). The
// moment is the one this machine recorded (backup.MarkSetAside), never a time of a line alone, which the old server wrote. A copy with no record
// is judged by its newest line, and a line dated after now says nothing. A copy that does not read is listed too, since its age cannot be judged.
func Overdue(dir string, now time.Time) ([]string, error) {
	olds, err := retiredDirs(filepath.Clean(dir))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var out []string
	for _, old := range olds {
		lines, err := retiredLines(old)
		at, marked, merr := backup.SetAsideAt(old)
		// A record from the future is a clock that ran ahead when the copy moved.
		if !marked || at.After(now) {
			at = time.Time{}
			for _, l := range lines {
				if t := l.At(); t.After(at) {
					at = t
				}
			}
		}
		if err != nil || merr != nil || at.After(now) || now.Sub(at) > keepOther {
			out = append(out, old)
		}
	}
	return out, nil
}

// retiredDirs are the directories <dir>.<n> beside dir.
func retiredDirs(dir string) ([]string, error) {
	parent, base := filepath.Dir(dir), filepath.Base(dir)
	ents, err := os.ReadDir(parent)
	if err != nil {
		return nil, err
	}
	re := regexp.MustCompile("^" + regexp.QuoteMeta(base) + `\.[0-9]{1,3}$`)
	var out []string
	for _, e := range ents {
		if e.IsDir() && re.MatchString(e.Name()) {
			out = append(out, filepath.Join(parent, e.Name()))
		}
	}
	return out, nil
}

// retiredLines are the lines of a retired copy that parse; its chain is not verified, since nothing is restored from the answer.
func retiredLines(dir string) ([]catalog.Line, error) {
	files, err := catalog.ReadFiles(dir)
	if err != nil {
		return nil, err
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
	return lines, nil
}

package hostcli

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
)

// HOST-1: the plain tar of step 4 is written in the work directory below the ops directory and the tree in the data directory. When the two are two
// disks, each is measured for the copy it holds; on one disk the two copies share it. A 4 GiB base is 20 GiB a copy, and the replay wants 1 GiB.
//
// Mutations: measuring the data disk alone (the tar fills the root disk after the old data moved), or asking one disk for one copy only.
func TestPreflightMeasuresTheDiskOfTheWorkDirectory(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	p := restore.Plan{Newest: now, To: now, Base: catalog.Line{N: 3, Size: 4 << 30}}
	var asked []string
	apart := okDeps(true)
	apart.WorkDir = t.TempDir()
	apart.SameDisk = func(string, string) bool { return false }
	free := map[bool]uint64{true: 19 << 30, false: 21 << 30}
	run := func(workShort, dataShort bool) string {
		asked = nil
		apart.FreeBytes = func(path string) (uint64, error) {
			asked = append(asked, path)
			if path == existingAncestor(apart.WorkDir) {
				return free[workShort], nil
			}
			return free[dataShort], nil
		}
		return problemsText(preflightProblems(p, apart, now, now, false))
	}
	if s := run(false, false); s != "" || len(asked) != 2 {
		t.Errorf("two disks with one copy each: %q, asked %v", s, asked)
	}
	if s := run(true, false); !strings.Contains(s, "plain tar") || !strings.Contains(s, apart.WorkDir) {
		t.Errorf("a work disk that cannot hold the tar: %q", s)
	}
	if s := run(false, true); !strings.Contains(s, "its extraction and the replay") || strings.Contains(s, "plain tar") {
		t.Errorf("a data disk that cannot hold the tree: %q", s)
	}
	one := apart
	one.SameDisk = func(string, string) bool { return true }
	one.FreeBytes = func(string) (uint64, error) { return 40 << 30, nil }
	if s := problemsText(preflightProblems(p, one, now, now, false)); !strings.Contains(s, "disk:") {
		t.Errorf("one disk that holds one copy and not two: %q", s)
	}
}

// The scratch recovery of a tenant restore and a rehearsal writes both copies into the work directory.
//
// Mutation: scratchSpace asking for one copy, or passing what it could not measure.
func TestScratchSpaceWantsBothCopies(t *testing.T) {
	base := catalog.Line{Size: 4 << 30}
	d := okDeps(false)
	d.FreeBytes = func(string) (uint64, error) { return 40 << 30, nil }
	if err := scratchSpace(d)(t.TempDir(), base); err == nil {
		t.Error("40 GiB took two copies of 20 GiB and 1 GiB of growth")
	}
	d.FreeBytes = func(string) (uint64, error) { return 41 << 30, nil }
	if err := scratchSpace(d)(t.TempDir(), base); err != nil {
		t.Error(err)
	}
	d.FreeBytes = func(string) (uint64, error) { return 0, errors.New("x") }
	if err := scratchSpace(d)(t.TempDir(), base); err == nil {
		t.Error("an unmeasurable disk passed")
	}
}

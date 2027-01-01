package hostlock

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeState(t *testing.T, path, body string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestAdoptRunClosesTheHostLikeARestore: every caller of RestoreOpen and CheckRestore is closed by adopt.json beside restore.json, and
// the commands of adopt itself are not. Mutations: RestoreOpen reading restore.json alone fails the open rows; finished_at alone closing
// the file fails "unknown result"; CheckRestoreFile reading adopt.json fails its column.
func TestAdoptRunClosesTheHostLikeARestore(t *testing.T) {
	const done = `,"finished_at":"2026-12-24T01:24:00Z"}`
	cases := []struct {
		name    string
		body    string
		open    bool
		unknown bool
	}{
		{"running", `{"run":"r1","result":"","finished_at":""}`, true, false},
		{"committed, not finished", `{"result":"adopted"}`, true, false},
		{"reverted, finished_at a placeholder", `{"result":"reverted","finished_at":"soon"}`, true, false},
		{"adopted and finished", `{"result":"adopted"` + done, false, false},
		{"reverted and finished", `{"result":"reverted"` + done, false, false},
		{"unknown result", `{"result":"committed"` + done, true, true},
		{"result of another type", `{"result":true` + done, true, true},
		{"finished with no result", `{"finished_at":"2026-12-24T01:24:00Z"}`, true, true},
		{"half a file", `{"result":"adopted","finished_at":"2026`, true, true},
		{"empty", ``, true, true},
		{"not an object", `[]`, true, true},
		{"over the limit", `{"result":"adopted"` + done + strings.Repeat(" ", MaxAdoptBytes), true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			restore := filepath.Join(t.TempDir(), "restore.json")
			writeState(t, AdoptPath(restore), c.body)
			open, err := RestoreOpen(restore)
			if err != nil || open != c.open {
				t.Fatalf("RestoreOpen = %v, %v; want %v", open, err, c.open)
			}
			cerr := CheckRestore(restore)
			if (cerr != nil) != c.open {
				t.Fatalf("CheckRestore = %v", cerr)
			}
			if c.open {
				// The callers print the error: it names the code, the file or the run, and the command a person types.
				if !errors.Is(cerr, ErrAdoptOpen) || !errors.Is(cerr, ErrRestoreOpen) || !strings.HasPrefix(cerr.Error(), "adopt_open: ") || !strings.Contains(cerr.Error(), AdoptStatusCommand) {
					t.Errorf("CheckRestore = %q", cerr)
				}
				var oe *AdoptOpenError
				if !errors.As(cerr, &oe) || oe.Unknown != c.unknown || strings.Contains(cerr.Error(), "unknown state") != c.unknown {
					t.Errorf("unknown = %v, want %v: %v", !c.unknown, c.unknown, cerr)
				}
				// An unreadable file may be months old, when the copy of the tool is gone: the message names the installed tool and
				// the remedy. Mutation: the copy alone, or no remedy.
				if c.unknown {
					move := "mv -n " + AdoptPath(restore) + " " + AdoptPath(restore) + ".damaged"
					if !strings.Contains(cerr.Error(), "`"+AdoptInstalledStatusCommand+"`") || !strings.Contains(cerr.Error(), move) {
						t.Errorf("no way out in %q", cerr)
					}
				}
			}
			if err := CheckRestoreFile(restore); err != nil {
				t.Errorf("adopt is refused by its own file: %v", err)
			}
		})
	}
}

func TestNoAdoptFileClosesNothingAndAnOpenRestoreStaysItsOwn(t *testing.T) {
	restore := filepath.Join(t.TempDir(), "restore.json")
	if err := CheckRestore(restore); err != nil {
		t.Fatalf("no file at all: %v", err)
	}
	writeState(t, restore, `{"started_at":"2026-12-24T01:00:00Z"}`)
	for name, err := range map[string]error{"CheckRestore": CheckRestore(restore), "CheckRestoreFile": CheckRestoreFile(restore)} {
		// An open restore refuses adopt's own commands too, and is not called an adopt run.
		if !errors.Is(err, ErrRestoreOpen) || errors.Is(err, ErrAdoptOpen) {
			t.Errorf("%s = %v", name, err)
		}
	}
}

// A directory at the name can not be read and counts as open. Mutation: treating every read failure as "no file" opens the host.
func TestAdoptFileThatCanNotBeReadCountsAsOpen(t *testing.T) {
	restore := filepath.Join(t.TempDir(), "restore.json")
	if err := os.Mkdir(AdoptPath(restore), 0o700); err != nil {
		t.Fatal(err)
	}
	if open, err := RestoreOpen(restore); err != nil || !open {
		t.Fatalf("RestoreOpen = %v, %v", open, err)
	}
	var oe *AdoptOpenError
	if err := CheckRestore(restore); !errors.As(err, &oe) || !oe.Unknown {
		t.Fatalf("CheckRestore = %v", err)
	}
}

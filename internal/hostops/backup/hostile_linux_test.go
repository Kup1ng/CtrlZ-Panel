//go:build linux

package backup

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// within fails the test when f does not return: an open of a FIFO that waits for a writer hangs for ever.
func within(t *testing.T, what string, f func() error) error {
	t.Helper()
	done := make(chan error, 1)
	go func() { done <- f() }()
	select {
	case err := <-done:
		return err
	case <-time.After(20 * time.Second):
		t.Fatalf("%s waits for ever", what)
		return nil
	}
}

// HOST-2 of D166: the staging volume belongs to the postgres container (uid 999) and the tar of a base is made by root. A link or a FIFO at one
// of the three names, or in place of the stage directory itself, ends the tar with an error, and nothing of the file behind a link is read.
//
// Mutations: writeBaseTar opening by path (os.Open follows the link and the secret is in the tar), an open without O_NONBLOCK (the FIFO hangs
// it), openStage following a link at the stage's name.
func TestBaseTarRefusesWhatTheContainerCanPlant(t *testing.T) {
	outside := t.TempDir()
	for _, n := range baseFiles() {
		if err := os.WriteFile(filepath.Join(outside, n), []byte("THE-ROOT-KEY"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	stageOf := func(plant func(path string) error) (string, string) {
		staging := t.TempDir()
		dir := filepath.Join(staging, "stage-x")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		for _, n := range baseFiles() {
			if err := os.WriteFile(filepath.Join(dir, n), []byte("of the database"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := plant(dir); err != nil {
			t.Fatal(err)
		}
		return staging, "stage-x"
	}
	swap := func(name string, with func(path string) error) func(string) error {
		return func(dir string) error {
			p := filepath.Join(dir, name)
			if err := os.Remove(p); err != nil {
				return err
			}
			return with(p)
		}
	}
	link := func(p string) error { return os.Symlink(filepath.Join(outside, "base.tar"), p) }
	// A link that stays inside the volume is one os.Root follows even under O_NOFOLLOW.
	inside := func(p string) error { return os.Symlink("pg_wal.tar", p) }
	for what, plant := range map[string]func(string) error{
		"a link out":             swap("base.tar", link),
		"a link inside":          swap("base.tar", inside),
		"a fifo":                 swap("base.tar", mkfifo),
		"a fifo at the manifest": swap("backup_manifest", mkfifo),
		"a link for the stage": func(dir string) error {
			if err := os.RemoveAll(dir); err != nil {
				return err
			}
			return os.Symlink(outside, dir)
		},
	} {
		staging, name := stageOf(plant)
		var tarred strings.Builder
		if err := within(t, what, func() error { return writeBaseTar(&tarred, staging, name) }); err == nil {
			t.Errorf("%s: the tar was made", what)
		}
		if strings.Contains(tarred.String(), "THE-ROOT-KEY") {
			t.Errorf("%s: a file of the host is in the tar", what)
		}
		if strings.Contains(what, "manifest") || strings.Contains(what, "stage") {
			if err := within(t, what, func() error { _, err := readManifest(staging, name); return err }); err == nil {
				t.Errorf("%s: the manifest was read", what)
			}
		}
	}
	staging, name := stageOf(func(string) error { return nil })
	if err := writeBaseTar(io.Discard, staging, name); err != nil {
		t.Fatalf("a plain stage: %v", err)
	}
}

// The same for the queue of `walarchive`: a link planted after the listing is not read. The listing itself passes over what is not a regular file,
// so this opens the name the way archiveOne does.
//
// Mutation: archiveOne opening by path.
func TestAQueuedNameSwappedForALinkIsNotArchived(t *testing.T) {
	r := newRig(t)
	ctx := context.Background()
	if _, err := r.env.WALRun(ctx); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(t.TempDir(), "kek_root")
	if err := os.WriteFile(secret, []byte("THE-ROOT-KEY"), 0o600); err != nil {
		t.Fatal(err)
	}
	w, err := r.env.writer()
	if err != nil {
		t.Fatal(err)
	}
	rc, err := r.env.loadRecipients()
	if err != nil {
		t.Fatal(err)
	}
	for what, plant := range map[string]func(string) error{
		"a link": func(p string) error { return os.Symlink(secret, p) },
		"a fifo": mkfifo,
	} {
		p := filepath.Join(r.env.Paths.WALArchive, seg3)
		_ = os.Remove(p)
		if err := plant(p); err != nil {
			t.Fatal(err)
		}
		if err := within(t, what, func() error {
			_, err := r.env.archiveOne(ctx, w, rc, map[string]string{}, seg3)
			return err
		}); err == nil {
			t.Errorf("%s: archived", what)
		}
		if _, err := os.Lstat(filepath.Join(r.env.Paths.Repo, "wal", "00000001", seg3+".zst.age")); err == nil {
			t.Errorf("%s: an object was written", what)
		}
	}
}

package restore

import (
	"archive/tar"
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

type ent struct {
	name string
	typ  byte
	body string
	link string
}

func mkTar(t *testing.T, es []ent) []byte {
	t.Helper()
	var b bytes.Buffer
	w := tar.NewWriter(&b)
	for _, e := range es {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		h := &tar.Header{Name: e.name, Typeflag: typ, Mode: 0o4777, Linkname: e.link}
		if typ == tar.TypeReg {
			h.Size = int64(len(e.body))
		}
		if err := w.WriteHeader(h); err != nil {
			t.Fatal(err)
		}
		if typ == tar.TypeReg {
			w.Write([]byte(e.body))
		}
	}
	w.Close()
	return b.Bytes()
}

func outer(t *testing.T, base, wal []ent) *bytes.Reader {
	t.Helper()
	return bytes.NewReader(mkTar(t, []ent{
		{name: "base.tar", body: string(mkTar(t, base))},
		{name: "pg_wal.tar", body: string(mkTar(t, wal))},
		{name: "backup_manifest", body: "{}"},
	}))
}

// The cluster comes out as pg_basebackup wrote it, with modes of 0600 and 0700 whatever the tar says.
func TestExtractBase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "data")
	err := ExtractBase(outer(t,
		[]ent{{name: "PG_VERSION", body: "18\n"}, {name: "base/", typ: tar.TypeDir}, {name: "base/1/1259", body: "x"}},
		[]ent{{name: "000000010000000000000003", body: "wal"}}), dir)
	if err != nil {
		t.Fatal(err)
	}
	for rel, want := range map[string]string{"PG_VERSION": "18\n", "base/1/1259": "x", "pg_wal/000000010000000000000003": "wal", "backup_manifest": "{}"} {
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)))
		if err != nil || string(b) != want {
			t.Errorf("%s: %q %v", rel, b, err)
		}
	}
	if fi, _ := os.Stat(filepath.Join(dir, "PG_VERSION")); fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("mode %v", fi.Mode())
	}
}

// A hostile object: every way out of the data directory, and every entry kind that pg_basebackup does not write, ends the restore.
func TestExtractBaseRefusesHostileTars(t *testing.T) {
	bad := map[string][]ent{
		"a parent path":      {{name: "../evil", body: "x"}},
		"a deep parent path": {{name: "base/../../evil", body: "x"}},
		"an absolute path":   {{name: "/etc/evil", body: "x"}},
		"a symlink":          {{name: "link", typ: tar.TypeSymlink, link: "/etc"}},
		"a hard link":        {{name: "link", typ: tar.TypeLink, link: "PG_VERSION"}},
		"a device":           {{name: "dev", typ: tar.TypeChar}},
		"a fifo":             {{name: "fifo", typ: tar.TypeFifo}},
		"a backslash":        {{name: `a\..\b`, body: "x"}},
	}
	for name, es := range bad {
		parent := t.TempDir()
		dir := filepath.Join(parent, "data")
		err := ExtractBase(outer(t, es, nil), dir)
		if !errors.Is(err, ErrTar) {
			t.Errorf("%s: %v", name, err)
		}
		if _, e := os.Lstat(filepath.Join(parent, "evil")); e == nil {
			t.Errorf("%s: wrote outside", name)
		}
	}
	// The outer tar must hold exactly the three members in order.
	for name, es := range map[string][]ent{
		"a missing manifest": {{name: "base.tar", body: string(mkTar(t, nil))}, {name: "pg_wal.tar", body: string(mkTar(t, nil))}},
		"a stranger member":  {{name: "base.tar", body: string(mkTar(t, nil))}, {name: "evil", body: "x"}},
	} {
		if err := ExtractBase(bytes.NewReader(mkTar(t, es)), filepath.Join(t.TempDir(), "d")); !errors.Is(err, ErrTar) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

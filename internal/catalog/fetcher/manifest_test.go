package fetcher

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// goodDir is a real run of two sources, to be damaged one rule at a time.
func goodDir(t *testing.T) (string, *source.Registry) {
	t.Helper()
	reg := registry(t,
		listSource("one/a", source.ClassFilters, "", aURL),
		listSource("two/b", source.ClassFilters, "", bURL),
		listSource("svc", source.ClassServices, "", "https://c.example.org/c.txt"),
	)
	g := served()
	dir, _ := mustRun(t, newFetcher(t, reg, &memState{}), source.ClassFilters, g)
	return dir, reg
}

func rewrite(t *testing.T, dir string, edit func(*Manifest)) {
	t.Helper()
	p := filepath.Join(dir, ManifestName)
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	var m Manifest
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	edit(&m)
	b, err = json.Marshal(&m)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
}

// ReadManifest is the one reader of sources.json, online and from a bundle: every rule it states is kept, each alone.
func TestReadManifestRefusesWhatABundleMustNotSay(t *testing.T) {
	cases := map[string]func(t *testing.T, dir string){
		"a source the registry does not know": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].ID = "nope/none" })
		},
		"a source of another class": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].ID = "svc" })
		},
		"a source twice": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[1].ID = m.Sources[0].ID })
		},
		"a result outside the list": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Result = "exploded" })
		},
		"a failed source that holds files": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Result = "refused" })
		},
		"no fetch time": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].FetchedAt = timeZero() })
		},
		"no licence text": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Licence = nil })
		},
		"a file that is not the source's URL count": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files = append(m.Sources[0].Files, m.Sources[0].Files[0]) })
		},
		"a file name that leaves the directory": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].Name = "../two~b/0.gz" })
		},
		"a file out of order": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].Name = "1.gz" })
		},
		"a hash in capitals": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].SHA256 = strings.ToUpper(m.Sources[0].Files[0].SHA256) })
		},
		"a hash that is short": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].SHA256 = "ab" })
		},
		"a size above max_bytes": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].Size = 1 << 40 })
		},
		"a negative size": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].Size = -1 })
		},
		"a licence above its column": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Licence.Size = 64<<10 + 1 })
		},
		"an ETag with a control byte": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].ETag = "a\x01b" })
		},
		"a Last-Modified that is not ASCII": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Files[0].LastModified = "caf\u00e9" })
		},
		"a month that is not a month": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Month = "2026-13" })
		},
		"not_modified that holds a file": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Sources[0].Result = ResultNotModified; m.Sources[0].ETag = `"v"` })
		},
		"another class": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Class = source.ClassServices })
		},
		"another version": func(t *testing.T, dir string) {
			rewrite(t, dir, func(m *Manifest) { m.Version = 2 })
		},
		"a file the manifest names that is not there": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, "one~a", "0.gz")); err != nil {
				t.Fatal(err)
			}
		},
		"a licence file that is a directory": func(t *testing.T, dir string) {
			p := filepath.Join(dir, "one~a", LicenceFile)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Mkdir(p, 0o700); err != nil {
				t.Fatal(err)
			}
		},
		"a field nobody defined": func(t *testing.T, dir string) {
			writeRaw(t, dir, `{"version":1,"class":"filters","sources":[],"extra":1}`)
		},
		"text after the manifest": func(t *testing.T, dir string) {
			writeRaw(t, dir, `{"version":1,"class":"filters","sources":[]} {}`)
		},
		// json.Decoder.More is false before a closing brace or bracket, so these two passed a check made with it.
		"a closing brace after the manifest": func(t *testing.T, dir string) {
			writeRaw(t, dir, `{"version":1,"class":"filters","sources":[]}}`)
		},
		"a closing bracket after the manifest": func(t *testing.T, dir string) {
			writeRaw(t, dir, `{"version":1,"class":"filters","sources":[]}]`)
		},
		"a manifest above its size": func(t *testing.T, dir string) {
			writeRaw(t, dir, `{"version":1,"class":"filters","sources":[]}`+strings.Repeat(" ", source.MaxSourcesJSON))
		},
		"no manifest": func(t *testing.T, dir string) {
			if err := os.Remove(filepath.Join(dir, ManifestName)); err != nil {
				t.Fatal(err)
			}
		},
	}
	for name, damage := range cases {
		t.Run(name, func(t *testing.T) {
			dir, reg := goodDir(t)
			if _, err := ReadManifest(os.DirFS(dir), reg, source.ClassFilters); err != nil {
				t.Fatalf("the undamaged directory is refused: %v", err)
			}
			damage(t, dir)
			if _, err := ReadManifest(os.DirFS(dir), reg, source.ClassFilters); err == nil {
				t.Fatal("accepted")
			}
		})
	}
}

func writeRaw(t *testing.T, dir, text string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, ManifestName), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The error says which rule and never a value of the file: a hostile bundle must not be able to put its own text into a log.
func TestReadManifestErrorsRepeatNoValue(t *testing.T) {
	dir, reg := goodDir(t)
	rewrite(t, dir, func(m *Manifest) { m.Sources[0].ID = "attacker-chosen-text/zzz" })
	_, err := ReadManifest(os.DirFS(dir), reg, source.ClassFilters)
	if err == nil || bytes.Contains([]byte(err.Error()), []byte("attacker")) {
		t.Fatalf("err = %v", err)
	}
}

// A manifest above its size cannot be written either: the writer and the reader hold one limit.
func TestWriteManifestHoldsTheSizeLimit(t *testing.T) {
	root, err := os.OpenRoot(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	m := &Manifest{Version: manifestVersion, Class: source.ClassFilters}
	for i := 0; i < 5000; i++ {
		m.Sources = append(m.Sources, Entry{ID: strings.Repeat("a", 200), Result: "refused"})
	}
	if err := writeManifest(root, m); err == nil {
		t.Fatal("a manifest above 1 MiB was written")
	}
}

// 5.7 items 3 and 5: the files of one source share one max_bytes budget, so a bundle whose files each fit but together do not is
// refused, as the online run would have refused the file that passed the budget. The sum may reach max_bytes exactly.
func TestReadManifestHoldsTheSumOfAFilesSizes(t *testing.T) {
	g := newFake()
	g.set(licenceURL, reply{body: licenceText})
	serveMonth(g, "2026-12", "dec")
	reg := geoRegistry(t) // max_bytes 4096, three files
	dir, _ := mustRun(t, newFetcher(t, reg, &memState{}), source.ClassGeoIP, g)
	for _, tc := range []struct {
		sizes [3]int64
		ok    bool
	}{
		{[3]int64{1365, 1365, 1366}, true},
		{[3]int64{1365, 1365, 1367}, false},
		{[3]int64{4096, 1, 0}, false},
		{[3]int64{3000, 3000, 3000}, false},
	} {
		rewrite(t, dir, func(m *Manifest) {
			for i := range tc.sizes {
				m.Sources[0].Files[i].Size = tc.sizes[i]
			}
		})
		_, err := ReadManifest(os.DirFS(dir), reg, source.ClassGeoIP)
		if (err == nil) != tc.ok {
			t.Errorf("sizes %v: err = %v, want ok = %v", tc.sizes, err, tc.ok)
		}
	}
}

// 5.7 item 3: the reader refuses an id the registry does not fetch. A source with URLs but no announcement is not fetched (fixed rule 4),
// so a hand-built bundle that carries it is refused, though the same bundle is read against the registry that announces it.
func TestReadManifestRefusesAnUnannouncedSource(t *testing.T) {
	dir, announced := goodDir(t)
	if _, err := ReadManifest(os.DirFS(dir), announced, source.ClassFilters); err != nil {
		t.Fatalf("the announced registry refuses its own bundle: %v", err)
	}
	unannounced := registry(t,
		listSource("one/a", source.ClassFilters, "", aURL),
		listSource("two/b", source.ClassFilters, "unannounced", bURL),
		listSource("svc", source.ClassServices, "", "https://c.example.org/c.txt"),
	)
	if _, err := ReadManifest(os.DirFS(dir), unannounced, source.ClassFilters); err == nil {
		t.Fatal("a source the registry does not announce was read")
	}
}

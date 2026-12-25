package gate

import (
	"bytes"
	"io/fs"
	"strings"
	"testing"
	"testing/fstest"
)

const services = `[
 {"slug":"gmail","wire_id":2,"category":"tools","name_en":"Gmail","name_fa":"جیمیل","source":"v2fly","license":"MIT","aliases":["google mail"],"single_reviewed":true,
  "domains":[{"pattern":"gmail.com","kind":"domain","source":"v2fly","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]},
 {"slug":"digikala","wire_id":4,"category":"shop","name_en":"Digikala","name_fa":"دیجی‌کالا","source":"own","license":"MIT","iranian":true,"single_reviewed":true,
  "domains":[{"pattern":"digikala.com","kind":"domain","source":"own","license":"MIT","checked":{"state":"alive","date":"2026-11-20"}}]}
]`

func tree(mutate func(fstest.MapFS)) fstest.MapFS {
	m := fstest.MapFS{
		"base/services.json":   {Data: []byte(services)},
		"base/protected.txt":   {Data: []byte("shaparak.ir\n")},
		"base/no-redirect.txt": {Data: []byte("domain example-bank.com\n")},
		"names.json":           {Data: []byte(`{"Tools":["Gmail","Google Mail","Drive"],"Shop":["Digikala"]}`)},
		"brands.json":          {Data: []byte(`{"services":[{"name_en":"Digikala"}]}`)},
		"logos.json":           {Data: []byte(`["gmail"]`)},
		"eval/held-out.txt":    {Data: []byte("example-bank.com\nshop.digikala.com\nnews.example.ir\n")},
		"eval/foreign.txt":     {Data: []byte("sanctions.example\n")},
	}
	if mutate != nil {
		mutate(m)
	}
	return m
}

func run(t *testing.T, m fstest.MapFS, args ...string) (int, string, string) {
	t.Helper()
	env := Env{
		ReadFile: func(p string) ([]byte, error) { return fs.ReadFile(m, p) },
		DirFS: func(p string) fs.FS {
			sub, err := fs.Sub(m, p)
			if err != nil {
				t.Fatal(err)
			}
			return sub
		},
	}
	var out, errOut bytes.Buffer
	code := Main(args, env, &out, &errOut)
	return code, out.String(), errOut.String()
}

var full = []string{"--base", "base", "--now", "2026-12-01", "--lab", "--names", "names.json", "--brands", "brands.json", "--logos", "logos.json", "--eval", "eval"}

func TestACleanBaseExitsZeroAndReportsCoverage(t *testing.T) {
	code, out, errOut := run(t, tree(nil), full...)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	for _, want := range []string{"RESULT: ok", "tools        2 of 3", "missing: Drive", "Iranian services (1): digikala", "held-out sample covered: 100.0%"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
}

func TestAFailedLineExitsOneAndNamesIt(t *testing.T) {
	m := tree(func(m fstest.MapFS) {
		m["base/services.json"] = &fstest.MapFile{Data: []byte(strings.Replace(services, `"wire_id":2`, `"wire_id":4`, 1))}
	})
	code, out, _ := run(t, m, full...)
	if code != 1 || !strings.Contains(out, "S1       FAIL (R)") || !strings.Contains(out, "RESULT: FAILED") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAnIranianBrandThatIsNotAnIranianServiceFailsS4(t *testing.T) {
	m := tree(func(m fstest.MapFS) {
		m["brands.json"] = &fstest.MapFile{Data: []byte(`{"services":[{"name_en":"Digikala"},{"name_en":"Gmail"},{"name_en":"Unknown Brand"}]}`)}
	})
	code, out, _ := run(t, m, full...)
	if code != 1 || !strings.Contains(out, "is not an Iranian service") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAHeldOutSampleUnder70PercentFailsS9(t *testing.T) {
	m := tree(func(m fstest.MapFS) {
		m["eval/held-out.txt"] = &fstest.MapFile{Data: []byte("example-bank.com\nother.example\nmore.example\n")}
	})
	code, out, _ := run(t, m, full...)
	if code != 1 || !strings.Contains(out, "S9") || !strings.Contains(out, "under 70%") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestAnUnreadableEvalFileIsNotAGreenLine(t *testing.T) {
	m := tree(func(m fstest.MapFS) { m["eval/held-out.txt"] = &fstest.MapFile{Data: []byte("Not A Name\n")} })
	if code, _, errOut := run(t, m, full...); code != 2 || !strings.Contains(errOut, "not a canonical name") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
	delete(m, "eval/held-out.txt")
	if code, _, _ := run(t, m, full...); code != 2 {
		t.Fatalf("a missing eval file exits %d, want 2", code)
	}
}

func TestSkippedLinesFailWhenRequired(t *testing.T) {
	args := []string{"--base", "base", "--now", "2026-12-01", "--lab"}
	if code, out, _ := run(t, tree(nil), args...); code != 0 || !strings.Contains(out, "S9       skipped") {
		t.Fatalf("exit %d\n%s", code, out)
	}
	if code, _, _ := run(t, tree(nil), append(args, "--require-all")...); code != 1 {
		t.Fatalf("--require-all exits %d, want 1", code)
	}
}

func TestThePreviousBaseHoldsSlugsAndIds(t *testing.T) {
	m := tree(func(m fstest.MapFS) {
		m["prev/services.json"] = &fstest.MapFile{Data: []byte(strings.Replace(services, `"wire_id":2`, `"wire_id":9`, 1))}
	})
	code, out, _ := run(t, m, append(full, "--previous", "prev")...)
	if code != 1 || !strings.Contains(out, "id changed from 9 to 2") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

func TestUsageAndReadErrorsExitTwo(t *testing.T) {
	for _, args := range [][]string{{}, {"--base", "base"}, {"--base", "base", "--now", "yesterday"}, {"--base", "nowhere", "--now", "2026-12-01"}, {"--bogus"}} {
		if code, _, _ := run(t, tree(nil), args...); code != 2 {
			t.Errorf("%v exits %d, want 2", args, code)
		}
	}
}

// scripts/service-gate always passes --require-all, and 8.7 leaves S8 out offline, so a complete input must exit 0 with it (S2-r1-4).
func TestACompleteInputPassesRequireAllWithoutS8(t *testing.T) {
	code, out, errOut := run(t, tree(nil), append(full, "--require-all")...)
	if code != 0 {
		t.Fatalf("exit %d\n%s\n%s", code, out, errOut)
	}
	if !strings.Contains(out, "S8       left out offline") || strings.Contains(out, "S8       FAIL") {
		t.Errorf("S8 is reported as left out, not as a failure:\n%s", out)
	}
}

// The new list must cover the sample at least as well as the one it replaces (S9, 8.7), which needs the previous base's share (S2-r1-10).
func TestAListThatCoversLessThanThePreviousOneFailsS9(t *testing.T) {
	sample := "a.example\nb.example\nc.example\nd.example\ne.example\nf.example\ng.example\nh.example\ni.example\nj.example\n"
	rows := func(n int) string {
		var b strings.Builder
		for _, c := range "abcdefghij"[:n] {
			b.WriteString("domain " + string(c) + ".example\n")
		}
		return b.String()
	}
	m := tree(func(m fstest.MapFS) {
		m["eval/held-out.txt"] = &fstest.MapFile{Data: []byte(sample)}
		m["base/no-redirect.txt"] = &fstest.MapFile{Data: []byte(rows(8))}
		m["prev/services.json"] = &fstest.MapFile{Data: []byte(services)}
		m["prev/protected.txt"] = &fstest.MapFile{Data: []byte("shaparak.ir\n")}
		m["prev/no-redirect.txt"] = &fstest.MapFile{Data: []byte(rows(10))}
	})
	if code, out, _ := run(t, m, full...); code != 0 {
		t.Fatalf("80%% of the sample is over the floor, exit %d\n%s", code, out)
	}
	code, out, _ := run(t, m, append(full, "--previous", "prev")...)
	if code != 1 || !strings.Contains(out, "was 100.0%") {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

// A sentinel that names a filter the registry lacks would drop that filter's entries with an alert at every build (S2-r1-10).
func TestASentinelThatNamesAnUnknownFilterFails(t *testing.T) {
	m := tree(func(m fstest.MapFS) {
		m["base/sentinels.yaml"] = &fstest.MapFile{Data: []byte("sentinels:\n  - host: google.com\n    filters: [ads-trackerz]\n")}
	})
	code, out, _ := run(t, m, full...)
	if code != 1 {
		t.Fatalf("exit %d\n%s", code, out)
	}
}

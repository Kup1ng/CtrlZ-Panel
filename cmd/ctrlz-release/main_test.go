package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)

func do(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := run(args, &out, &errw, now)
	return code, out.String(), errw.String()
}

func compose(t *testing.T) string {
	t.Helper()
	p, err := filepath.Abs(filepath.Join("..", "..", "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestUsage(t *testing.T) {
	if code, _, _ := do(t); code != 2 {
		t.Errorf("no args: %d", code)
	}
	if code, _, _ := do(t, "frobnicate"); code != 2 {
		t.Errorf("unknown command: %d", code)
	}
	if code, _, e := do(t, "pack", "--bogus"); code != 1 || !strings.Contains(e, "usage: pack") {
		t.Errorf("bad flag: %d %q", code, e)
	}
}

func TestSourcesListsTheState(t *testing.T) {
	p := filepath.Join(t.TempDir(), "s.yaml")
	text := "inputs:\n  - {name: a, kind: file, url: 'https://example.test/a', licence: MIT, announced: 2026-12-01}\n  - {name: b, kind: file, url: 'https://example.test/b', licence: MIT}\n  - {name: c, kind: image, service: caddy, licence: Apache-2.0}\n"
	if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
		t.Fatal(err)
	}
	code, out, e := do(t, "sources", "--sources", p)
	if code != 0 {
		t.Fatalf("%d %s", code, e)
	}
	for _, want := range []string{"a\tfile\tannounced\tunpinned", "b\tfile\tunannounced\tunpinned", "c\timage\tunannounced\timage-pin-in-compose"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
	// pin of an input that was never announced stops before any request.
	if code, _, e := do(t, "pin", "--sources", p, "--cache", t.TempDir(), "b"); code != 1 || !strings.Contains(e, "no announced date") {
		t.Errorf("pin unannounced: %d %q", code, e)
	}
}

func TestComposeAndImages(t *testing.T) {
	c := compose(t)
	code, out, e := do(t, "compose", "--compose", c, "--version", "3")
	if code != 0 || !strings.Contains(out, "image: ctrlz/panel:3") || !strings.Contains(out, "build: !reset null") {
		t.Fatalf("compose: %d %q %s", code, out, e)
	}
	dst := filepath.Join(t.TempDir(), "release.yml")
	if code, _, e := do(t, "compose", "--compose", c, "--version", "3", "--out", dst); code != 0 {
		t.Fatalf("compose --out: %s", e)
	}
	if b, _ := os.ReadFile(dst); string(b) != out {
		t.Error("--out and stdout differ")
	}
	if code, _, _ := do(t, "compose", "--compose", c, "--version", "3", "--out", dst); code != 1 {
		t.Error("an existing release.yml was overwritten")
	}
	code, plan, e := do(t, "images", "--compose", c, "--version", "3")
	if code != 0 || !strings.Contains(plan, "built ctrlz/panel:3\n") || !strings.Contains(plan, "pull postgres:") || !strings.Contains(plan, "@sha256:") {
		t.Fatalf("images: %d %q %s", code, plan, e)
	}
	// check S5 against an images directory with no archive fails.
	if code, _, _ := do(t, "images", "--compose", c, "--release-yml", dst, "--images", t.TempDir()); code != 1 {
		t.Error("check passed with no archives")
	}
}

// With the registry given, the plan stops at the first image the owner was not told about, and prints nothing
// before it, so the script that reads the plan pulls nothing.
func TestImagePlanNeedsTheAnnouncements(t *testing.T) {
	c := compose(t)
	b, err := os.ReadFile(filepath.Join("..", "..", "tools", "release", "sources.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	// The dates of the real list change with what the owner was told, so both cases are copies of it: one with no date on any
	// entry, one with a date on every image.
	var none []string
	for _, l := range strings.Split(strings.ReplaceAll(string(b), "\r\n", "\n"), "\n") {
		if !strings.HasPrefix(l, "    announced:") {
			none = append(none, l)
		}
	}
	plan := func(text string) (int, string, string) {
		p := filepath.Join(t.TempDir(), "s.yaml")
		if err := os.WriteFile(p, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
		return do(t, "images", "--compose", c, "--version", "3", "--sources", p)
	}
	text := strings.Join(none, "\n")
	code, out, e := plan(text)
	if code != 1 || out != "" || !strings.Contains(e, "no announced date") {
		t.Fatalf("unannounced: %d %q %q", code, out, e)
	}
	code, out, e = plan(strings.ReplaceAll(text, "    feeds: panel images/\n", "    feeds: panel images/\n    announced: 2026-12-01\n"))
	if code != 0 || !strings.Contains(out, "pull postgres:") {
		t.Fatalf("announced: %d %q %q", code, out, e)
	}
}

// The generic build proves nothing, so the two kinds whose own builder proves them are refused by it.
func TestBuildDirRefusesKindsWithTheirOwnBuilder(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "root.zone"), []byte("."), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, kind := range []string{"dnsroot", "panel"} {
		out := filepath.Join(t.TempDir(), "b")
		code, _, e := do(t, "build", "dir", "--kind", kind, "--from", src, "--out", out)
		if code == 0 || !strings.Contains(e, "build "+kind) {
			t.Errorf("%s: code %d, %q", kind, code, e)
		}
		if _, err := os.Stat(out); err == nil {
			t.Errorf("%s: a refused build left a directory", kind)
		}
	}
	out := filepath.Join(t.TempDir(), "b")
	if code, _, e := do(t, "build", "dir", "--kind", "xray", "--from", src, "--out", out); code != 0 {
		t.Errorf("xray: %d %q", code, e)
	}
}

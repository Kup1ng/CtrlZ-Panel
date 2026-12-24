package hostfw

import (
	"reflect"
	"strings"
	"testing"
	"time"
)

var now = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)

func file(mut func(*File)) []byte {
	f := File{Nodes: []string{"185.12.64.7"}, Sources9443: []string{"185.12.64.7"}, Probes: []string{"185.12.64.7"}, RoleProbes: []string{"2a01:4f8::7"}, WrittenAt: now}
	if mut != nil {
		mut(&f)
	}
	b, err := Marshal(f)
	if err != nil {
		panic(err)
	}
	return b
}

func TestParseGoodFile(t *testing.T) {
	s, at, err := Parse(file(nil), false)
	if err != nil || len(s.Nodes) != 1 || len(s.RoleProbes) != 1 || !at.Equal(now) {
		t.Fatalf("%+v %v %v", s, at, err)
	}
}

// A worker of the release before writes enrol_open while the host tool is already new. The file is read whole and the
// field changes nothing.
//
// Mutations it catches: the field removed from File (the reader refuses unknown fields, so the sets would freeze and
// host_firewall stand for a day); the field read into the sets again (Sets has no such field to read it into).
func TestParseReadsAndIgnoresTheRetiredEnrolOpen(t *testing.T) {
	want, _, err := Parse(file(nil), false)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{"true", "false"} {
		b := []byte(strings.Replace(string(file(nil)), `"written_at"`, `"enrol_open":`+v+`,"written_at"`, 1))
		if !strings.Contains(string(b), `"enrol_open":`+v) {
			t.Fatalf("the field was not put into the file: %s", b)
		}
		got, at, err := Parse(b, false)
		if err != nil || !at.Equal(now) || !reflect.DeepEqual(got, want) {
			t.Errorf("enrol_open %s: %+v %v %v", v, got, at, err)
		}
	}
}

func TestParseRefusesWholeFileAndNeverQuotesAValue(t *testing.T) {
	const marker = "MARKER-xyz"
	cases := map[string]func(*File){
		"prefix":        func(f *File) { f.Nodes = []string{"185.12.64.7/32"} },
		"name":          func(f *File) { f.Nodes = []string{marker} },
		"loopback":      func(f *File) { f.Nodes = []string{"127.0.0.1"} },
		"link-local":    func(f *File) { f.Sources9443 = []string{"fe80::1"} },
		"unspecified":   func(f *File) { f.Nodes = []string{"0.0.0.0"} },
		"multicast":     func(f *File) { f.Nodes = []string{"224.0.0.1"} },
		"zone":          func(f *File) { f.Nodes = []string{"fe80::1%eth0"} },
		"v4-in-v6":      func(f *File) { f.Nodes = []string{"::ffff:185.12.64.7"} },
		"private probe": func(f *File) { f.Probes = []string{"10.0.0.7"} },
		"private role":  func(f *File) { f.RoleProbes = []string{"192.168.1.7"} },
		"no time":       func(f *File) { f.WrittenAt = time.Time{} },
	}
	for name, mut := range cases {
		b := file(mut)
		_, _, err := Parse(b, false)
		if err == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if strings.Contains(err.Error(), marker) || strings.Contains(err.Error(), "185.12") || strings.Contains(err.Error(), "10.0.0.7") {
			t.Errorf("%s: the error quotes a value: %v", name, err)
		}
	}
	// A private node address is a source and not a probe: allowed (a private path, P4 4.2), but never in a probe set.
	if _, _, err := Parse(file(func(f *File) { f.Nodes = []string{"10.0.0.7"} }), false); err != nil {
		t.Errorf("a private node source: %v", err)
	}
	if _, _, err := Parse(file(func(f *File) { f.Probes = []string{"10.0.0.7"} }), true); err != nil {
		t.Errorf("a lab build may probe a private address: %v", err)
	}
}

func TestParseLimits(t *testing.T) {
	many := make([]string, 65)
	for i := range many {
		many[i] = "185.12.64." + strings.Repeat("1", 1)
	}
	raw := `{"nodes":["` + strings.Join(many, `","`) + `"],"written_at":"2026-12-06T10:00:00Z"}`
	if _, _, err := Parse([]byte(raw), false); err == nil || !strings.Contains(err.Error(), "more than 64") {
		t.Errorf("65 addresses: %v", err)
	}
	if _, err := Marshal(File{Nodes: many}); err == nil {
		t.Error("the writer made a file the reader refuses")
	}
	if _, _, err := Parse(make([]byte, MaxBytes+1), false); err == nil {
		t.Error("a file over 64 KiB accepted")
	}
	for _, bad := range []string{`{"nodes":[],"extra":1,"written_at":"2026-12-06T10:00:00Z"}`, `{"nodes":[]} {}`, `[]`, ``} {
		if _, _, err := Parse([]byte(bad), false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestFresh(t *testing.T) {
	for _, c := range []struct {
		at   time.Duration
		want bool
	}{{0, true}, {-2 * time.Minute, true}, {-4 * time.Minute, false}, {30 * time.Second, true}, {2 * time.Minute, false}} {
		if got := Fresh(now.Add(c.at), now); got != c.want {
			t.Errorf("written_at %v from now: %v", c.at, got)
		}
	}
}

func TestStateStanding(t *testing.T) {
	var s State
	if s.Standing(now, false) || !s.Standing(now, true) {
		t.Fatal("a missing state stands on a release only")
	}
	s.CheckedAt = now
	if s.Standing(now, true) {
		t.Fatal("a clean fresh state stands")
	}
	if !s.Standing(now.Add(6*time.Minute), true) {
		t.Fatal("a dead timer does not show")
	}
	s.LastFailureAt = now.Add(-23 * time.Hour)
	if !s.Standing(now, false) {
		t.Fatal("a failure of 23 hours ago does not stand")
	}
	s.LastFailureAt = now.Add(-25 * time.Hour)
	s.TableChangedAt = now.Add(-25 * time.Hour)
	if s.Standing(now, false) {
		t.Fatal("a failure of 25 hours ago stands")
	}
	s.Failures = []string{"x"}
	if !s.Standing(now, false) {
		t.Fatal("a failure in the last run does not stand")
	}
}

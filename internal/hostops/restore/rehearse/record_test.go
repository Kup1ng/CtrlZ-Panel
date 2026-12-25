package rehearse

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func goodReport() Report {
	rep := Report{V: 1, Started: "2026-12-01T10:00:00Z", Finished: "2026-12-01T10:20:00Z", Release: "1.4.0", Target: "2026-12-01T09:00:00Z", Good: true}
	for n := 1; n <= 10; n++ {
		rep.Results = append(rep.Results, Result{N: n, Name: Name(n), Status: StatusOK, Seconds: 3, Facts: map[string]int{"rows": 4}})
	}
	return rep
}

func marshalReport(t *testing.T, rep Report) []byte {
	t.Helper()
	b, err := json.MarshalIndent(rep, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// TestParseRecordTakesAGoodRecordAndRefusesADoctoredOne (9.10: `ctrlz backup rehearsed FILE`): the record that Run writes is taken with the hash of its bytes; a lie in
// the good flag, a failed or missing check, a renamed check, an unknown field, a time in the future, a version that is not one and a second value are each refused.
// Mutation: dropping the allOK comparison lets the doctored good flag pass; dropping DisallowUnknownFields lets the extra field pass.
func TestParseRecordTakesAGoodRecordAndRefusesADoctoredOne(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	rep, err := ParseRecord(marshalReport(t, goodReport()), now)
	if err != nil || len(rep.SHA256) != 64 || !rep.Good || rep.Detail()["check_9"] != "ok" || rep.Detail()["sha256"] != rep.SHA256 {
		t.Fatalf("%+v %v", rep, err)
	}
	mut := func(name string, fn func(r *Report), want string) {
		t.Helper()
		r := goodReport()
		fn(&r)
		if _, err := ParseRecord(marshalReport(t, r), now); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	mut("a failed check under good=true", func(r *Report) { r.Results[6].Status = StatusFailed }, "does not agree")
	mut("not good", func(r *Report) {
		r.Results[6].Status = StatusFailed
		r.Good = false
	}, "not good")
	mut("a missing check", func(r *Report) { r.Results = r.Results[:9] }, "not ten")
	mut("a renamed check", func(r *Report) { r.Results[2].Name = "secrets_open" }, "check 3")
	mut("an unknown status", func(r *Report) { r.Results[0].Status = "fine" }, "status")
	mut("the future", func(r *Report) { r.Finished = "2026-12-05T00:00:00Z" }, "future")
	mut("ends before it starts", func(r *Report) { r.Started = "2026-12-01T11:00:00Z" }, "times")
	mut("a release that is a path", func(r *Report) { r.Release = "../x" }, "release")
	mut("a number named like a path", func(r *Report) { r.Results[0].Facts = map[string]int{"../x": 1} }, "number")
	if _, err := ParseRecord([]byte(strings.Replace(string(marshalReport(t, goodReport())), `"v": 1,`, `"v": 1, "extra": 1,`, 1)), now); err == nil {
		t.Error("an unknown field passed")
	}
	if _, err := ParseRecord(append(marshalReport(t, goodReport()), []byte(`{"v":1}`)...), now); err == nil {
		t.Error("a second value passed")
	}
	if _, err := ParseRecord([]byte(strings.Repeat("x", MaxRecord+1)), now); err == nil {
		t.Error("an oversize record passed")
	}
}

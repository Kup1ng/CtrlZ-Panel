package rehearse

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"time"
)

// MaxRecord bounds a record file: ten checks with a few numbers each are a few KiB.
const MaxRecord = 64 << 10

var (
	releaseRe  = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	factNameRe = regexp.MustCompile(`^[a-z0-9_]{1,48}$`)
)

// ParseRecord reads the record that a rehearsal on another machine wrote (p7-admin-ops 9.10: `ctrlz backup rehearsed FILE` on the server) and judges it as strictly
// as the server would judge its own: the shape is the one Run writes, nothing unknown is accepted, every check is named and numbered as in Name, and `good` is true
// only when all ten are ok. A record that is not good is refused, since only a good rehearsal moves the due date, and one dated after now is refused, since it
// would hold the due date in the future. It returns the report with SHA256 set to the hash of the bytes given, which is what ops_runs keeps.
func ParseRecord(b []byte, now time.Time) (Report, error) {
	var rep Report
	if len(b) > MaxRecord {
		return rep, errors.New("the record is over its size limit")
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&rep); err != nil {
		return Report{}, errors.New("the record is not a rehearsal record")
	}
	if dec.More() {
		return Report{}, errors.New("the record holds more than one value")
	}
	if rep.V != 1 {
		return Report{}, errors.New("the record is of a version this host does not know")
	}
	if !releaseRe.MatchString(rep.Release) {
		return Report{}, errors.New("the record's release is not a version")
	}
	started, e1 := time.Parse("2006-01-02T15:04:05Z", rep.Started)
	finished, e2 := time.Parse("2006-01-02T15:04:05Z", rep.Finished)
	if e1 != nil || e2 != nil || finished.Before(started) {
		return Report{}, errors.New("the record's times do not read, or end before they start")
	}
	if finished.After(now.Add(5 * time.Minute)) {
		return Report{}, errors.New("the record is dated in the future")
	}
	if rep.Target != "" {
		if _, err := time.Parse("2006-01-02T15:04:05Z", rep.Target); err != nil {
			return Report{}, errors.New("the record's target does not read")
		}
	}
	if len(rep.Results) != 10 {
		return Report{}, fmt.Errorf("the record holds %d checks, not ten", len(rep.Results))
	}
	allOK := true
	for i, r := range rep.Results {
		if r.N != i+1 || r.Name != Name(r.N) {
			return Report{}, fmt.Errorf("check %d of the record is not check %d of 9.10", i+1, i+1)
		}
		switch r.Status {
		case StatusOK:
		case StatusFailed, StatusNotBuilt, StatusPartial, StatusSkipped:
			allOK = false
		default:
			return Report{}, fmt.Errorf("check %d has a status this host does not know", r.N)
		}
		if r.Status == StatusOK && (r.Step != "" || len(r.At) > 0) {
			return Report{}, fmt.Errorf("check %d is ok and still says where it failed", r.N)
		}
		if r.Seconds < 0 || len(r.Facts) > 64 {
			return Report{}, fmt.Errorf("check %d has numbers out of range", r.N)
		}
		for k := range r.Facts {
			if !factNameRe.MatchString(k) {
				return Report{}, fmt.Errorf("check %d has a number with a name this host does not accept", r.N)
			}
		}
	}
	if rep.Good != allOK {
		return Report{}, errors.New("the record's good flag does not agree with its checks")
	}
	if !rep.Good {
		return Report{}, errors.New("the record is not good: a rehearsal that did not hold moves no due date, and the run on its machine already said which check failed")
	}
	sum := sha256.Sum256(b)
	rep.SHA256 = hex.EncodeToString(sum[:])
	return rep, nil
}

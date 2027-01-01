// Package opsrec is the one definition of what the host tool tells the panel about backups and other host operations (p7-admin-ops 9.1,
// 9.4, 9.5, 9.11): the closed record that `ctrlz-admin ops-record` reads on standard input, the shape of the `ops_status` row, and the
// table of conditions that turns that row and the `ops_runs` rows into the alerts of the worker's watch and the problems of the /backup page.
//
// It sits in a package of its own so that the three sides that touch the rows (the host tool that writes them, the admin command that
// stores them, the worker and the page that judge them) cannot read the same fact two ways. A record names counts, sizes, times and
// closed words: never a key, a phone, a row or the content of a file (9.1).
package opsrec

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"time"

	"github.com/google/uuid"
)

// Kind of an ops_runs row (PS item 12 of p7-admin-ops 3).
type Kind string

// The kinds of the ops_runs CHECK.
const (
	KindBase          Kind = "base"
	KindClickHouse    Kind = "clickhouse"
	KindSecrets       Kind = "secrets"
	KindRehearsal     Kind = "rehearsal"
	KindRestore       Kind = "restore"
	KindTenantRestore Kind = "tenant_restore"
	KindUpgrade       Kind = "upgrade"
	KindRollback      Kind = "rollback"
)

// ParseKind is the one way to make a Kind from text that came from outside this package (a row, a record): false when it is not on the list.
func ParseKind(s string) (Kind, bool) {
	k := Kind(s)
	return k, k.Valid()
}

// Valid reports membership.
func (k Kind) Valid() bool {
	switch k {
	case KindBase, KindClickHouse, KindSecrets, KindRehearsal, KindRestore, KindTenantRestore, KindUpgrade, KindRollback:
		return true
	}
	return false
}

// State of an ops_runs row.
type State string

// The states of the ops_runs CHECK.
const (
	StateRunning State = "running"
	StateOK      State = "ok"
	StateFailed  State = "failed"
)

// Valid reports membership.
func (s State) Valid() bool { return s == StateRunning || s == StateOK || s == StateFailed }

// TimeLayout is the one form of a time in a record: second precision, UTC.
const TimeLayout = "2006-01-02T15:04:05Z"

// MaxRecord is the most bytes `ops-record` reads: a record is far smaller, and the cap keeps a stuck pipe from filling the admin's memory.
const MaxRecord = 16 << 10

// Run is one ops_runs row as the host tool reports it. The host makes the id, so a record that waited in `pending/` and is sent again
// is the same row, never a second one.
type Run struct {
	ID         string         `json:"id"`
	Kind       Kind           `json:"kind"`
	State      State          `json:"state"`
	StartedAt  string         `json:"started_at"`
	FinishedAt string         `json:"finished_at,omitempty"`
	Version    string         `json:"version,omitempty"`
	Detail     map[string]any `json:"detail,omitempty"`
}

// Record is what `ctrlz-admin ops-record` reads: exactly one of Run and Status.
type Record struct {
	V      int     `json:"v"`
	Run    *Run    `json:"run,omitempty"`
	Status *Status `json:"status,omitempty"`
}

// Newest is the newest object of one kind in the repository.
type Newest struct {
	At   string `json:"at"`
	Size int64  `json:"size"`
}

// Status is the ops_status row (9.4 last paragraph): everything the worker's watch and the page judge, in one object of at most 8 KiB. A
// time is a TimeLayout string and "" is unknown. The host writes it at least every 5 minutes (the `wal` run), which is what makes a dead
// timer visible: the row ages and backup_status_stale fires (9.5).
type Status struct {
	// At is when the host tool wrote this row; the table's `at` column is the database's own clock and is what the watch ages.
	At string `json:"at"`
	// Initialised is true once `backup init` has made the repository and the key.
	Initialised bool `json:"initialised"`
	// WindowFrom and WindowTo bound the newest recovery window (the second that can be restored).
	WindowFrom string `json:"window_from,omitempty"`
	WindowTo   string `json:"window_to,omitempty"`
	// Newest is the newest object of each kind: base, wal, clickhouse, secrets.
	Newest map[string]Newest `json:"newest,omitempty"`
	// Waiting is the number of segments in the queue; OldestWaitingAt is the modification time of the oldest.
	Waiting         int    `json:"waiting"`
	OldestWaitingAt string `json:"oldest_waiting_at,omitempty"`
	// FreeBytes and TotalBytes are those of the repository's disk.
	FreeBytes  int64 `json:"free_bytes"`
	TotalBytes int64 `json:"total_bytes"`
	// Recipients are the fingerprints of the recipients the objects are made for, RecipientHash the hash of recipients.txt ("" when
	// there is none), RecipientsChangedAt when that hash last changed.
	Recipients          []string `json:"recipients,omitempty"`
	RecipientHash       string   `json:"recipient_hash,omitempty"`
	RecipientsChangedAt string   `json:"recipients_changed_at,omitempty"`
	// ArmedAt is when a recipient was first seen: the reference of a backup that is due but never ran (a kind with no good run yet is late
	// that long after it).
	ArmedAt string `json:"armed_at,omitempty"`
	// GapAt is the time of the newest gap line that has no base after it ("" when none).
	GapAt string `json:"gap_at,omitempty"`
	// AckedAt is the time of the newest line the off-site machine acknowledged; CompleteSetAt the time of the newest complete set up to it.
	AckedLine     int64  `json:"acked_line,omitempty"`
	AckedAt       string `json:"acked_at,omitempty"`
	CompleteSetAt string `json:"complete_set_at,omitempty"`
	// VerifyAt and VerifyOK are the last `verify`; Conflicts counts queued segments that differ from their line (9.4).
	VerifyAt  string `json:"verify_at,omitempty"`
	VerifyOK  *bool  `json:"verify_ok,omitempty"`
	Conflicts int    `json:"conflicts,omitempty"`
	// RetentionHeld says retention holds back because the clock of the host and the times of the catalog disagree (9.5).
	RetentionHeld bool `json:"retention_held,omitempty"`
	// AuditOK is whether the audit chain held at the last check, and HeadUnsigned whether a `head` was refused its signature (9.4).
	AuditOK      *bool `json:"audit_ok,omitempty"`
	HeadUnsigned bool  `json:"head_unsigned,omitempty"`
	// OldVolumeEndsAt is when the old data volume of a restore goes (9.6), RestoreOpen whether restore.json is open.
	OldVolumeEndsAt string `json:"old_volume_ends_at,omitempty"`
	RestoreOpen     bool   `json:"restore_open,omitempty"`
}

var (
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	keyRe     = regexp.MustCompile(`^[a-z][a-z0-9_]{0,31}$`)
	wordRe    = regexp.MustCompile(`^[A-Za-z0-9._:+@/ -]{0,128}$`)
	hexRe     = regexp.MustCompile(`^[0-9a-f]{16,64}$`)
)

// ErrRecord is every refusal of Decode: the text names the field and never echoes a value.
var ErrRecord = errors.New("opsrec: the record is not valid")

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrRecord, fmt.Sprintf(format, a...))
}

// Decode reads one record, refusing unknown fields, a second value, and anything the closed shape does not allow.
func Decode(r io.Reader) (Record, error) {
	b, err := io.ReadAll(io.LimitReader(r, MaxRecord+1))
	if err != nil {
		return Record{}, err
	}
	if len(b) > MaxRecord {
		return Record{}, bad("over %d bytes", MaxRecord)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	dec.UseNumber()
	var rec Record
	if err := dec.Decode(&rec); err != nil {
		return Record{}, bad("it does not decode")
	}
	if dec.More() {
		return Record{}, bad("more than one value")
	}
	var extra json.RawMessage
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return Record{}, bad("text after the record")
	}
	return rec, rec.Validate()
}

// Validate judges a record. It does not touch the clock: a time only has to be a time.
func (rec Record) Validate() error {
	if rec.V != 1 {
		return bad("v is 1")
	}
	if (rec.Run == nil) == (rec.Status == nil) {
		return bad("exactly one of run and status")
	}
	if rec.Run != nil {
		return rec.Run.validate()
	}
	return rec.Status.validate()
}

func okTime(s string) bool {
	_, err := time.Parse(TimeLayout, s)
	return err == nil
}

func (r *Run) validate() error {
	if _, err := uuid.Parse(r.ID); err != nil || len(r.ID) != 36 {
		return bad("run.id is a uuid")
	}
	if !r.Kind.Valid() || !r.State.Valid() {
		return bad("run.kind or run.state is not on its list")
	}
	if !okTime(r.StartedAt) {
		return bad("run.started_at is not a time")
	}
	if r.State == StateRunning && r.FinishedAt != "" {
		return bad("a running run has no finished_at")
	}
	if r.State != StateRunning && !okTime(r.FinishedAt) {
		return bad("a finished run has a finished_at")
	}
	if r.Version != "" && !versionRe.MatchString(r.Version) {
		return bad("run.version is not a version")
	}
	if len(r.Detail) > 32 {
		return bad("run.detail has over 32 keys")
	}
	for k, v := range r.Detail {
		if !keyRe.MatchString(k) {
			return bad("a key of run.detail is not a word")
		}
		switch x := v.(type) {
		case bool:
		case json.Number:
			if _, err := x.Int64(); err != nil {
				return bad("run.detail.%s is not an integer", k)
			}
		case string:
			if !wordRe.MatchString(x) {
				return bad("run.detail.%s is not a plain word", k)
			}
		default:
			return bad("run.detail.%s is not a number, a flag or a word", k)
		}
	}
	return nil
}

func (s *Status) validate() error {
	for name, v := range map[string]string{
		"at": s.At, "window_from": s.WindowFrom, "window_to": s.WindowTo, "oldest_waiting_at": s.OldestWaitingAt,
		"recipients_changed_at": s.RecipientsChangedAt, "armed_at": s.ArmedAt, "gap_at": s.GapAt, "acked_at": s.AckedAt, "complete_set_at": s.CompleteSetAt,
		"verify_at": s.VerifyAt, "old_volume_ends_at": s.OldVolumeEndsAt,
	} {
		if v != "" && !okTime(v) {
			return bad("status.%s is not a time", name)
		}
	}
	if !okTime(s.At) {
		return bad("status.at is a time")
	}
	if s.Waiting < 0 || s.FreeBytes < 0 || s.TotalBytes < 0 || s.AckedLine < 0 || s.Conflicts < 0 {
		return bad("a count is negative")
	}
	if len(s.Recipients) > 8 {
		return bad("status.recipients holds over 8 fingerprints")
	}
	for _, f := range s.Recipients {
		if !hexRe.MatchString(f) {
			return bad("a fingerprint is not hex")
		}
	}
	if s.RecipientHash != "" && !hexRe.MatchString(s.RecipientHash) {
		return bad("status.recipient_hash is not hex")
	}
	for k, n := range s.Newest {
		switch k {
		case "base", "wal", "clickhouse", "secrets":
		default:
			return bad("status.newest names a kind that does not exist")
		}
		if !okTime(n.At) || n.Size < 0 {
			return bad("status.newest.%s is off", k)
		}
	}
	return nil
}

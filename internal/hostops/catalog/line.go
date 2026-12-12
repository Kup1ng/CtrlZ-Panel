// Package catalog is the signed catalog of the backup repository (p7-admin-ops 9.4): one fsynced JSON line per object, chained by
// the SHA-256 of the previous line (across monthly files too) and signed with an Ed25519 key that the owner has the public half of.
// Anyone can make an age object for a public recipient, so nothing in the repository is trusted because it opens: a restore, a
// verify and the off-site pull trust only what this chain names, and only a chain that a key in verify.pub signs.
//
// The package has two halves. The pure half (Line, Verify) reads bytes, so the pull on another machine and the restore on a new
// server use the same judge. The writer half (Writer) appends under the catalog lock and is used by the host tool only.
package catalog

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// Kind is the kind of a catalog line.
type Kind string

// The kinds of 9.4. Four name no object: gap, restore, key and head.
const (
	KindBase       Kind = "base"
	KindWAL        Kind = "wal"
	KindClickHouse Kind = "clickhouse"
	KindSecrets    Kind = "secrets"
	KindGap        Kind = "gap"
	KindRestore    Kind = "restore"
	KindKey        Kind = "key"
	KindHead       Kind = "head"
)

// HasObject reports whether a line of this kind names an object in the repository.
func (k Kind) HasObject() bool {
	switch k {
	case KindBase, KindWAL, KindClickHouse, KindSecrets:
		return true
	}
	return false
}

func (k Kind) valid() bool {
	return k.HasObject() || k == KindGap || k == KindRestore || k == KindKey || k == KindHead
}

// Genesis is the previous-line hash of the first line of a chain.
const Genesis = "0000000000000000000000000000000000000000000000000000000000000000"

// TimeLayout is the one form of a time in a line: second precision, UTC, so a line has one text for one instant.
const TimeLayout = "2006-01-02T15:04:05Z"

// Counts are the row counts of a base line (9.4): the rehearsal checks the restored database has rows where these have (9.10).
type Counts struct {
	AdminUsers int64 `json:"admin_users"`
	Plans      int64 `json:"plans"`
	Tenants    int64 `json:"tenants"`
	Users      int64 `json:"users"`
	AuditLog   int64 `json:"audit_log"`
}

// RestoreInfo is what a restore line holds (9.7 Audit). Of is non-zero on a copy that a new monthly file carries forward: it
// names the line the values were first written in, so the copies of one restore are one restore.
type RestoreInfo struct {
	Of          int64    `json:"of,omitempty"`
	To          string   `json:"to,omitempty"`
	Flags       []string `json:"flags,omitempty"`
	Timeline    int      `json:"timeline"`
	Parent      int      `json:"parent"`
	ForkLSN     string   `json:"fork_lsn,omitempty"`
	StoppedAt   string   `json:"stopped_at"`
	PromotedAt  string   `json:"promoted_at"`
	HeadID      int64    `json:"head_id"`
	CutHeadID   int64    `json:"cut_head_id,omitempty"`
	CutHeadHash string   `json:"cut_head_hash,omitempty"`
}

// Origin is the number of the line these values were first written in.
func (r RestoreInfo) Origin(n int64) int64 {
	if r.Of != 0 {
		return r.Of
	}
	return n
}

// HeadInfo is a head line: the newest config_log.seq, and the newest audit_log id and hash, which is the export of the chain head
// outside the database that R44 asks for (9.4).
type HeadInfo struct {
	ConfigSeq int64  `json:"config_seq"`
	AuditID   int64  `json:"audit_id"`
	AuditHash string `json:"audit_hash"`
}

// Line is one line of the catalog. The order of the fields is the order of the text, and the text is the canonical form: Verify
// refuses a line whose bytes are not what Marshal makes of its values, so one line has one text and one hash.
type Line struct {
	N      int64  `json:"n"`
	Prev   string `json:"prev"`
	Kind   Kind   `json:"kind"`
	Name   string `json:"name,omitempty"`
	Size   int64  `json:"size,omitempty"`
	SHA256 string `json:"sha256,omitempty"` // of the ciphertext
	Time   string `json:"time"`
	SysID  string `json:"sysid"`
	Rcpt   string `json:"rcpt"` // hash of recipients.txt

	// Timeline is of a base and of a WAL line; the rest of the block is a base's.
	Timeline  int     `json:"timeline,omitempty"`
	StartLSN  string  `json:"start_lsn,omitempty"`
	EndLSN    string  `json:"end_lsn,omitempty"`
	StartTime string  `json:"start_time,omitempty"`
	EndTime   string  `json:"end_time,omitempty"`
	PGVersion string  `json:"pg_version,omitempty"`
	Migration int     `json:"migration,omitempty"`
	Release   string  `json:"release,omitempty"`
	Counts    *Counts `json:"counts,omitempty"`

	// Plain is the SHA-256 of a WAL file's plain content: an archive_command that runs again after a crash is judged by it.
	Plain string `json:"plain,omitempty"`
	// Reason of a gap line.
	Reason  string       `json:"reason,omitempty"`
	Restore *RestoreInfo `json:"restore,omitempty"`
	Head    *HeadInfo    `json:"head,omitempty"`
	// NewKey of a key line: the public half that signs the lines after it, base64.
	NewKey string `json:"new_key,omitempty"`

	Sig string `json:"sig"`
}

var (
	hex64Re   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	lsnRe     = regexp.MustCompile(`^[0-9A-F]{1,8}/[0-9A-F]{1,8}$`)
	reasonRe  = regexp.MustCompile(`^[a-z][a-z_]{0,31}$`)
	versionRe = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
	sysIDRe   = regexp.MustCompile(`^[0-9]{1,20}$`)
	flagRe    = regexp.MustCompile(`^[a-z-]{1,24}$`)
)

// signedPrefix separates this signature from any other made with the same key by another program.
const signedPrefix = "ctrlz-catalog-v1\n"

// Marshal is the canonical text of a line, without its newline.
func (l Line) Marshal() ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(l); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// signedBytes is what the signature covers: the canonical text of the line with an empty signature.
func (l Line) signedBytes() ([]byte, error) {
	l.Sig = ""
	b, err := l.Marshal()
	if err != nil {
		return nil, err
	}
	return append([]byte(signedPrefix), b...), nil
}

// Hash is the hex SHA-256 of a line's text, which the next line names.
func Hash(text []byte) string {
	s := sha256.Sum256(text)
	return hex.EncodeToString(s[:])
}

// ParseLine reads one line, refusing unknown fields, trailing text and any form but the canonical one, and validates it.
func ParseLine(text []byte) (Line, error) {
	var l Line
	dec := json.NewDecoder(bytes.NewReader(text))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&l); err != nil {
		return Line{}, errors.New("catalog: a line does not decode")
	}
	if dec.More() {
		return Line{}, errors.New("catalog: a line has text after its object")
	}
	canon, err := l.Marshal()
	if err != nil || !bytes.Equal(canon, text) {
		return Line{}, errors.New("catalog: a line is not in canonical form")
	}
	if err := l.Validate(); err != nil {
		return Line{}, err
	}
	return l, nil
}

// Validate checks the grammar of every field of a line, so a value that reaches a path, a shell or a screen was judged here.
func (l Line) Validate() error {
	bad := func(what string) error { return fmt.Errorf("catalog: line %d: %s", l.N, what) }
	if l.N < 1 {
		return bad("the number is below 1")
	}
	if !hex64Re.MatchString(l.Prev) {
		return bad("prev is not a SHA-256")
	}
	if !l.Kind.valid() {
		return bad("the kind is unknown")
	}
	if _, err := time.Parse(TimeLayout, l.Time); err != nil {
		return bad("the time is not a UTC time")
	}
	if !sysIDRe.MatchString(l.SysID) {
		return bad("the system id is not a number")
	}
	if !hex64Re.MatchString(l.Rcpt) && l.Rcpt != "" {
		return bad("the recipient hash is not a SHA-256")
	}
	if l.Kind.HasObject() {
		if !ObjectNameOK(l.Kind, l.Name) {
			return bad("the object name is not one the repository holds")
		}
		if l.Size <= 0 || !hex64Re.MatchString(l.SHA256) {
			return bad("the object has no size or hash")
		}
		if l.Rcpt == "" {
			return bad("the object names no recipient hash")
		}
	} else if l.Name != "" || l.Size != 0 || l.SHA256 != "" {
		return bad("a line without an object names one")
	}
	switch l.Kind {
	case KindBase:
		if l.Timeline < 1 || !lsnRe.MatchString(l.StartLSN) || !lsnRe.MatchString(l.EndLSN) || !validTime(l.StartTime) || !validTime(l.EndTime) {
			return bad("a base line lacks its timeline, positions or times")
		}
		if !versionRe.MatchString(l.PGVersion) || !versionRe.MatchString(l.Release) || l.Migration < 1 || l.Counts == nil {
			return bad("a base line lacks its versions or counts")
		}
	case KindWAL:
		if l.Timeline < 1 || !hex64Re.MatchString(l.Plain) {
			return bad("a WAL line lacks its timeline or plain hash")
		}
	case KindGap:
		if !reasonRe.MatchString(l.Reason) {
			return bad("a gap line lacks its reason")
		}
	case KindRestore:
		r := l.Restore
		if r == nil || r.Timeline < 1 || r.Parent < 0 || !validTime(r.StoppedAt) || !validTime(r.PromotedAt) || r.HeadID < 0 {
			return bad("a restore line lacks its values")
		}
		if r.To != "" && !validTime(r.To) {
			return bad("a restore line's target time is not a UTC time")
		}
		for _, f := range r.Flags {
			if !flagRe.MatchString(f) {
				return bad("a restore flag is not a flag name")
			}
		}
		if (r.CutHeadID != 0) != (r.CutHeadHash != "") || (r.CutHeadHash != "" && !hex64Re.MatchString(r.CutHeadHash)) {
			return bad("a restore line's cut head is incomplete")
		}
		if r.ForkLSN != "" && !lsnRe.MatchString(r.ForkLSN) {
			return bad("a restore line's fork position is not a position")
		}
	case KindHead:
		h := l.Head
		if h == nil || h.ConfigSeq < 0 || h.AuditID < 0 || (h.AuditHash != "" && !hex64Re.MatchString(h.AuditHash)) {
			return bad("a head line lacks its values")
		}
	case KindKey:
		if _, err := ParsePublicKey(l.NewKey); err != nil {
			return bad("a key line names no public key")
		}
	}
	if l.Kind != KindBase && (l.StartLSN != "" || l.EndLSN != "" || l.StartTime != "" || l.EndTime != "" || l.PGVersion != "" || l.Migration != 0 || l.Release != "" || l.Counts != nil) {
		return bad("a line other than a base holds base fields")
	}
	if l.Kind != KindWAL && l.Plain != "" {
		return bad("a line other than a WAL line holds a plain hash")
	}
	if l.Kind != KindBase && l.Kind != KindWAL && l.Timeline != 0 {
		return bad("a line holds a timeline it has no use for")
	}
	if l.Kind != KindGap && l.Reason != "" || l.Kind != KindRestore && l.Restore != nil || l.Kind != KindHead && l.Head != nil || l.Kind != KindKey && l.NewKey != "" {
		return bad("a line holds the fields of another kind")
	}
	sig, err := base64.StdEncoding.DecodeString(l.Sig)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return bad("the signature is not an Ed25519 signature")
	}
	return nil
}

func validTime(s string) bool {
	_, err := time.Parse(TimeLayout, s)
	return err == nil
}

// At is the time of the line.
func (l Line) At() time.Time {
	t, _ := time.Parse(TimeLayout, l.Time)
	return t
}

// ObjectDir is the directory below the repository root that holds the line's object ("" for a line without one).
func ObjectDir(l Line) string {
	switch l.Kind {
	case KindBase:
		return "base"
	case KindClickHouse:
		return "clickhouse"
	case KindSecrets:
		return "secrets"
	case KindWAL:
		return "wal/" + fmt.Sprintf("%08X", l.Timeline)
	}
	return ""
}

// ObjectPath is the object's path below the repository root, with slashes.
func ObjectPath(l Line) string {
	if d := ObjectDir(l); d != "" {
		return d + "/" + l.Name
	}
	return ""
}

var (
	setNameRe  = regexp.MustCompile(`^(base|clickhouse|secrets)-[0-9]{8}T[0-9]{6}Z-[0-9]{1,6}\.zst\.age$`)
	walNameRe  = regexp.MustCompile(`^([0-9A-F]{8})([0-9A-F]{16})(\.partial|\.[0-9A-F]{8}\.backup)?\.zst\.age$`)
	histNameRe = regexp.MustCompile(`^([0-9A-F]{8})\.history\.zst\.age$`)
)

// ObjectNameOK reports whether name is an object name of the kind: `<kind>-<UTC time>-<n>.zst.age`, or a WAL name (segment,
// `.partial`, `.backup`, `.history`) with `.zst.age` (9.4). Nothing else is in the tree.
func ObjectNameOK(k Kind, name string) bool {
	switch k {
	case KindBase, KindClickHouse, KindSecrets:
		return setNameRe.MatchString(name) && strings.HasPrefix(name, string(k)+"-")
	case KindWAL:
		return walNameRe.MatchString(name) || histNameRe.MatchString(name)
	}
	return false
}

// WALTimeline is the timeline number a WAL file name carries (the first 8 hex digits of a segment, or the number of a history file).
func WALTimeline(name string) (int, bool) {
	var hexTL string
	if m := walNameRe.FindStringSubmatch(name); m != nil {
		hexTL = m[1]
	} else if m := histNameRe.FindStringSubmatch(name); m != nil {
		hexTL = m[1]
	} else {
		return 0, false
	}
	var n int
	if _, err := fmt.Sscanf(hexTL, "%X", &n); err != nil || n < 1 {
		return 0, false
	}
	return n, true
}

// PlainWALName strips the object suffix: the name PostgreSQL knows the file by.
func PlainWALName(name string) string { return strings.TrimSuffix(name, ".zst.age") }

// IsHistory reports whether the object is a timeline history file.
func IsHistory(name string) bool { return histNameRe.MatchString(name) }

// IsSegment reports whether the object is a full WAL segment (not .partial, .backup or .history).
func IsSegment(name string) bool {
	m := walNameRe.FindStringSubmatch(name)
	return m != nil && m[3] == ""
}

// SegmentOf is the 16-hex-digit position of a segment name, which orders segments of one timeline.
func SegmentOf(name string) (string, bool) {
	m := walNameRe.FindStringSubmatch(name)
	if m == nil || m[3] != "" {
		return "", false
	}
	return m[2], true
}

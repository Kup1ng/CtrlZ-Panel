package opsrec

import (
	"sort"
	"time"
)

// AlertKind is a kind of the worker's backup watch (9.5). The set is closed: an alert reaches the admin page, and the kinds are the
// strings that migrations 0169 and 0170 teach worker_alert_close.
type AlertKind string

// The alerts of the table of 9.5.
const (
	AlertStatusStale       AlertKind = "backup_status_stale"
	AlertWALLate           AlertKind = "backup_wal_late"
	AlertBaseLate          AlertKind = "backup_base_late"
	AlertClickHouseLate    AlertKind = "backup_clickhouse_late"
	AlertGap               AlertKind = "backup_gap"
	AlertNoRecipient       AlertKind = "backup_no_recipient"
	AlertRecipientsChanged AlertKind = "backup_recipients_changed"
	AlertVerifyFailed      AlertKind = "backup_verify_failed"
	AlertAuditChainBroken  AlertKind = "audit_chain_broken"
	AlertNoOffsite         AlertKind = "backup_no_offsite"
	AlertOffsiteLate       AlertKind = "backup_offsite_late"
	AlertDisk              AlertKind = "backup_disk"
	AlertOldDataVolume     AlertKind = "old_data_volume"
	AlertRehearsalLate     AlertKind = "rehearsal_late"
	AlertUpgradeFailed     AlertKind = "upgrade_failed"
)

// AllAlerts lists the kinds in the order of the table.
func AllAlerts() []AlertKind {
	return []AlertKind{
		AlertStatusStale, AlertWALLate, AlertBaseLate, AlertClickHouseLate, AlertGap, AlertNoRecipient, AlertRecipientsChanged,
		AlertVerifyFailed, AlertAuditChainBroken, AlertNoOffsite, AlertOffsiteLate, AlertDisk, AlertOldDataVolume, AlertRehearsalLate,
		AlertUpgradeFailed,
	}
}

// Valid reports membership.
func (k AlertKind) Valid() bool {
	switch k {
	case AlertStatusStale, AlertWALLate, AlertBaseLate, AlertClickHouseLate, AlertGap, AlertNoRecipient, AlertRecipientsChanged,
		AlertVerifyFailed, AlertAuditChainBroken, AlertNoOffsite, AlertOffsiteLate, AlertDisk, AlertOldDataVolume, AlertRehearsalLate,
		AlertUpgradeFailed:
		return true
	}
	return false
}

// Severity of a kind, from the table.
func (k AlertKind) Severity() string {
	switch k {
	case AlertClickHouseLate, AlertNoOffsite, AlertDisk, AlertOldDataVolume:
		return "warning"
	}
	return "critical"
}

// The ages of 9.5 (D31).
const (
	StaleAfter       = 15 * time.Minute
	WALLateAfter     = 15 * time.Minute
	BaseLateAfter    = 26 * time.Hour
	CHLateAfter      = 26 * time.Hour
	RecipientsWindow = 24 * time.Hour
	OffsiteAckAfter  = 24 * time.Hour
	OffsiteSetAfter  = 50 * time.Hour
	RehearsalAfter   = 32 * 24 * time.Hour
	RehearsalDue     = 28 * 24 * time.Hour
	OldVolumeWarn    = 48 * time.Hour
	clockSlack       = 5 * time.Minute // a status time later than now by more than this was written by a wrong clock
	DiskFreeFloor    = 20              // percent
)

// Facts are what the watch and the page know: the status row with the database's own time of its last write, the time of the newest
// good run of each kind that has one, and the state of the newest upgrade or rollback run.
type Facts struct {
	Now      time.Time
	StatusAt time.Time // ops_status.at, the database clock; zero when there is no row
	Status   *Status   // nil when there is no row or it did not decode
	LastGood map[Kind]time.Time
	// UpgradeFailed is the state of the newest upgrade or rollback run: true when it failed.
	UpgradeFailed bool
}

func parse(s string) time.Time {
	t, _ := time.Parse(TimeLayout, s)
	return t
}

// Time is a status time, zero when empty.
func Time(s string) time.Time { return parse(s) }

// Conditions is the table of 9.5: which alerts hold now. It is pure, so the worker's watch and the page read the same answer. A host that
// was never installed (no row at all) holds none, because nothing says it should have run; a row that stopped being written holds only
// backup_status_stale, because every other field of it is then old news; so does one that does not decode.
func Conditions(f Facts) []AlertKind {
	var out []AlertKind
	add := func(k AlertKind, when bool) {
		if when {
			out = append(out, k)
		}
	}
	// The one condition that needs no status row: an upgrade that failed.
	add(AlertUpgradeFailed, f.UpgradeFailed)
	if f.StatusAt.IsZero() {
		return sorted(out)
	}
	// A row that does not decode holds backup_status_stale at once, whatever its age: nobody can read a field of it, and its age is the
	// age of the last write, which a writer of such rows renews every five minutes, so waiting for it to age would never raise anything
	// (P7B6-r1-18). Like an old row it keeps the alerts that are open, since it says nothing that could end them.
	if f.Status == nil || f.Now.Sub(f.StatusAt) > StaleAfter {
		return sorted(append(out, AlertStatusStale))
	}
	s := f.Status
	// Before `backup init` a run only records the status: nothing else is judged, the missing recipient is the one thing to say.
	add(AlertNoRecipient, s.RecipientHash == "")
	if s.RecipientHash == "" || !s.Initialised {
		return sorted(out)
	}
	armed := parse(s.ArmedAt) // the reference of a kind that never had a good run: how long a backup has been due
	late := func(k Kind, after time.Duration) bool {
		ref := f.LastGood[k]
		if ref.IsZero() {
			ref = armed
		}
		return !ref.IsZero() && f.Now.Sub(ref) > after
	}
	if t := parse(s.OldestWaitingAt); !t.IsZero() && f.Now.Sub(t) > WALLateAfter {
		out = append(out, AlertWALLate)
	} else if w := parse(s.WindowTo); w.After(f.Now.Add(clockSlack)) {
		// A window dated ahead (a base made while the clock ran ahead, and no other) says nothing about the WAL: the newest wal line does.
		if at := parse(s.Newest["wal"].At); at.IsZero() || f.Now.Sub(at).Abs() > WALLateAfter {
			out = append(out, AlertWALLate)
		}
	} else if !w.IsZero() && f.Now.Sub(w) > WALLateAfter {
		out = append(out, AlertWALLate)
	}
	add(AlertBaseLate, late(KindBase, BaseLateAfter))
	add(AlertClickHouseLate, late(KindClickHouse, CHLateAfter))
	add(AlertGap, s.GapAt != "")
	if t := parse(s.RecipientsChangedAt); !t.IsZero() && f.Now.Sub(t) < RecipientsWindow {
		out = append(out, AlertRecipientsChanged)
	}
	// A retention that held back is in the same alert: it is the nightly run's check of the copies that found something to look at,
	// and the run's own log says which.
	add(AlertVerifyFailed, (s.VerifyOK != nil && !*s.VerifyOK) || s.Conflicts > 0 || s.RetentionHeld)
	add(AlertAuditChainBroken, (s.AuditOK != nil && !*s.AuditOK) || s.HeadUnsigned)
	if s.AckedAt == "" {
		out = append(out, AlertNoOffsite)
	} else {
		a, c := parse(s.AckedAt), parse(s.CompleteSetAt)
		add(AlertOffsiteLate, f.Now.Sub(a) > OffsiteAckAfter || c.IsZero() || f.Now.Sub(c) > OffsiteSetAfter)
	}
	add(AlertDisk, s.TotalBytes > 0 && s.FreeBytes*100 < s.TotalBytes*DiskFreeFloor)
	if t := parse(s.OldVolumeEndsAt); !t.IsZero() && t.Sub(f.Now) < OldVolumeWarn {
		out = append(out, AlertOldDataVolume)
	}
	add(AlertRehearsalLate, late(KindRehearsal, RehearsalAfter))
	return sorted(out)
}

func sorted(k []AlertKind) []AlertKind {
	sort.Slice(k, func(i, j int) bool { return k[i] < k[j] })
	return k
}

// RehearsalDueAt is when the next rehearsal is due (9.10): 28 days after the last good one, or after the recipients were first set.
func RehearsalDueAt(f Facts) time.Time {
	ref := f.LastGood[KindRehearsal]
	if ref.IsZero() && f.Status != nil {
		ref = parse(f.Status.ArmedAt)
	}
	if ref.IsZero() {
		return time.Time{}
	}
	return ref.Add(RehearsalDue)
}

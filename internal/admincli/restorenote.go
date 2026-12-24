package admincli

import (
	"context"
	"flag"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The notes of the restore commands (p7-admin-ops 9.7, 9.9, 9.12): `audit-note system.restore`, `tenant.restore` and `user.phone_settled`. The
// host writes them with no admin session, and every value is judged here a second time: the host is root, but a note is a row of a chain
// that is kept for good, so nothing but the closed forms of audit/p7restore.go reaches it.

// restoreNote holds the flags of the three notes. A flag that a note does not read is left at its zero value.
type restoreNote struct {
	to, staleFacts, closingOnly, undelete, forkLSN, cutHead, only, onlyIDs, reason, choice *string
	clickhouse, secrets, skipCH                                                            *string
	timeline, parent, inserted, refused, keyLines                                          *int
	stoppedAt, promotedAt, headID, cutHeadID                                               *int64
}

func restoreNoteFlags(fs *flag.FlagSet) *restoreNote {
	return &restoreNote{
		to:          fs.String("to", "", "system.restore: the point in time, RFC 3339 UTC, empty for the end of the WAL; release.upgraded, release.rolled_back: the release now in use"),
		staleFacts:  fs.String("stale-facts", "", "system.restore: the reason of the flag"),
		closingOnly: fs.String("closing-only", "", "system.restore: the reason of the flag"),
		undelete:    fs.String("undelete", "", "system.restore: the reason of the flag"),
		clickhouse:  fs.String("clickhouse", "", "system.restore: yes when ClickHouse was restored"),
		secrets:     fs.String("secrets", "", "system.restore: yes when files of a secrets object were put in place"),
		skipCH:      fs.String("skip-clickhouse", "", "system.restore: yes when --skip-clickhouse ended the ClickHouse step"),
		keyLines:    fs.Int("key-lines", 0, "system.restore: the number of key lines that step 8 put back"),
		timeline:    fs.Int("timeline", 0, "system.restore: the new timeline"),
		parent:      fs.Int("parent", 0, "system.restore: the timeline it left"),
		forkLSN:     fs.String("fork-lsn", "", "system.restore: where the new timeline left its parent, HI/LO"),
		stoppedAt:   fs.Int64("stopped-at", 0, "system.restore: unix seconds"),
		promotedAt:  fs.Int64("promoted-at", 0, "system.restore: unix seconds"),
		headID:      fs.Int64("head-id", 0, "system.restore: the head the replay left"),
		cutHeadID:   fs.Int64("cut-head-id", 0, "system.restore: the catalog head above it"),
		cutHead:     fs.String("cut-head", "", "system.restore: the hash of that head (cut to eight characters)"),
		only:        fs.String("only", "", "tenant.restore: comma-separated scopes: whole, erasure, profile, rules, endpoint"),
		onlyIDs:     fs.String("only-ids", "", "tenant.restore: comma-separated ids of the scopes that name one"),
		inserted:    fs.Int("inserted", 0, "tenant.restore: rows inserted"),
		refused:     fs.Int("refused", 0, "tenant.restore: rows refused"),
		reason:      fs.String("reason", "", "tenant.restore: the reason of --undo-erasure, empty for none"),
		choice:      fs.String("choice", "", "user.phone_settled: kept or changed"),
	}
}

func reasonFlagOf(name, v string) (audit.RestoreReason, error) {
	if v == "" {
		return audit.RestoreReasonNone, nil
	}
	r, ok := audit.ParseRestoreReason(v)
	if !ok {
		return "", usageErr("--%s takes one reason of the closed list", name)
	}
	return r, nil
}

func runRestoreNote(ctx context.Context, env Env, action, tenant string, f *restoreNote) error {
	var ev audit.AdminEvent
	switch action {
	case "system.restore":
		e, err := f.systemRestore()
		if err != nil {
			return err
		}
		ev = e
	case "tenant.restore":
		e, err := f.tenantRestore(tenant)
		if err != nil {
			return err
		}
		ev = e
	default:
		id, err := uuid.Parse(tenant)
		if err != nil || id == uuid.Nil {
			return usageErr("--tenant is required (the account's id)")
		}
		c, ok := audit.ParsePhoneChoice(*f.choice)
		if !ok {
			return usageErr("--choice is kept or changed")
		}
		ev = audit.UserPhoneSettled{Tenant: id, Choice: c}
	}
	return withTools(ctx, env, func(t *Tools) error {
		return t.Store.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
			_, err := audit.Admin(g, env.Now(), uuid.Nil, netip.Addr{}, ev)
			return err
		})
	})
}

func (f *restoreNote) systemRestore() (audit.SystemRestore, error) {
	var ev audit.SystemRestore
	var err error
	if *f.to != "" {
		t, perr := time.Parse("2006-01-02T15:04:05Z", *f.to)
		if perr != nil {
			return ev, usageErr("--to is a UTC time such as 2026-12-01T10:00:00Z")
		}
		ev.To = t.Unix()
	}
	if ev.StaleFacts, err = reasonFlagOf("stale-facts", *f.staleFacts); err != nil {
		return ev, err
	}
	if ev.ClosingOnly, err = reasonFlagOf("closing-only", *f.closingOnly); err != nil {
		return ev, err
	}
	if ev.Undelete, err = reasonFlagOf("undelete", *f.undelete); err != nil {
		return ev, err
	}
	ev.ClickHouse = *f.clickhouse == "yes"
	ev.Secrets = *f.secrets == "yes"
	ev.SkipClickHouse = *f.skipCH == "yes"
	if *f.keyLines < 0 || *f.keyLines > 1000 {
		return ev, usageErr("--key-lines is a small count")
	}
	ev.KeyLines = *f.keyLines
	if *f.timeline < 1 || *f.parent < 1 || *f.timeline <= *f.parent {
		return ev, usageErr("--timeline must be above --parent, and both at least 1")
	}
	ev.Timeline, ev.Parent = *f.timeline, *f.parent
	hi, lo, ok := audit.ForkLSNOf(*f.forkLSN)
	if !ok {
		return ev, usageErr("--fork-lsn is two hexadecimal numbers joined by a slash")
	}
	ev.ForkLSNHi, ev.ForkLSNLo = hi, lo
	if *f.stoppedAt <= 0 || *f.promotedAt < *f.stoppedAt {
		return ev, usageErr("--stopped-at and --promoted-at are unix seconds, in that order")
	}
	ev.StoppedAt, ev.PromotedAt = *f.stoppedAt, *f.promotedAt
	if *f.headID < 0 || *f.cutHeadID < 0 {
		return ev, usageErr("a head id is not negative")
	}
	ev.HeadID, ev.CutHeadID = *f.headID, *f.cutHeadID
	ev.CutHead = audit.HashPrintNone
	if *f.cutHead != "" {
		ev.CutHead = audit.HashPrintOf(*f.cutHead)
	}
	return ev, nil
}

func (f *restoreNote) tenantRestore(tenant string) (audit.TenantRestore, error) {
	var ev audit.TenantRestore
	id, err := uuid.Parse(tenant)
	if err != nil || id == uuid.Nil {
		return ev, usageErr("--tenant is required (the account's id)")
	}
	ev.Tenant = id
	ev.Only = []audit.RestoreScope{}
	ev.OnlyIDs = []uuid.UUID{}
	for _, s := range strings.Split(*f.only, ",") {
		sc, ok := audit.ParseRestoreScope(s)
		if !ok {
			return ev, usageErr("--only takes whole, erasure, profile, rules or endpoint, comma-separated")
		}
		ev.Only = append(ev.Only, sc)
	}
	if *f.onlyIDs != "" {
		for _, s := range strings.Split(*f.onlyIDs, ",") {
			u, err := uuid.Parse(s)
			if err != nil || u == uuid.Nil || u.String() != s {
				return ev, usageErr("--only-ids takes ids")
			}
			ev.OnlyIDs = append(ev.OnlyIDs, u)
		}
	}
	if *f.inserted < 0 || *f.refused < 0 {
		return ev, usageErr("a count is not negative")
	}
	ev.Inserted, ev.Refused = *f.inserted, *f.refused
	if ev.Reason, err = reasonFlagOf("reason", *f.reason); err != nil {
		return ev, err
	}
	return ev, nil
}

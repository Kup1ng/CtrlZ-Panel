package app

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/Kup1ng/CtrlZ-Shared/netclass"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/closed"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The writer of the host firewall's node file (p6-ops 9.5). `ctrlz firewall apply` opens TCP 9443 and 4460 and UDP 123 to the
// addresses in this file and to no other, so a panel whose worker does not write it has no node: none can enrol, reach the
// hub or take time from chrony. The reader judges the file as hostile (internal/hostfw); this half only says what is in it.
const (
	// nodesFileEvery is how often the rows are read. With the path unit it is how long a new token waits for 9443.
	nodesFileEvery = 10 * time.Second
	// nodesFileRewrite is the age at which an unchanged file is written again, for written_at: after hostfw.MaxAge the reader
	// takes it for stale, and so does the host tool of a release before. It is under a minute so that the write falls on the
	// fifth or sixth tick.
	nodesFileRewrite = 50 * time.Second
	// nodesReadFailures is the reads in a row, a minute of them, after which a failing read is an alert: one lost
	// connection is not, and a row that can never be read must not leave the file going stale in silence.
	nodesReadFailures = 6
)

// nodesReason is why the file is not current, as the alert's params and the log say it.
type nodesReason string

const (
	// nodesTooMany is a set over the reader's limit: hostfw.ErrTooMany, with which the last file stays, or
	// hostfw.ErrSourcesCut, with which the file is written without the enrolment sources.
	nodesTooMany nodesReason = "nodes_file_too_many"
	// nodesProxySource is hostfw.ErrProxySource: a node or a host that enrols dials from a proxy address and is not let in.
	nodesProxySource nodesReason = "nodes_file_proxy_source"
	nodesWrite       nodesReason = "nodes_file_write"
	nodesRead        nodesReason = "nodes_file_read"
)

// Valid reports membership.
func (r nodesReason) Valid() bool {
	return r == nodesTooMany || r == nodesProxySource || r == nodesWrite || r == nodesRead
}

// nodesScope is the key of the alert. It is not `panel`, the key of what `firewall apply` itself records, so that neither
// condition ends the other's alert.
type nodesScope string

const nodesScopeFile nodesScope = "nodes_file"

func (s nodesScope) String() string { return string(s) }
func (s nodesScope) Valid() bool    { return s == nodesScopeFile }

type nodesAlert struct {
	Reason nodesReason `json:"reason"`
}

// nodesFile is the loop.
type nodesFile struct {
	dir string
	// lab keeps private addresses in the probe sets, as the lab's node routes accept them.
	lab bool
	st  *store.Store
	log *slog.Logger
	now appclock.Func

	last    []byte    // the content last written, without written_at
	wroteAt time.Time // zero: write at the next step
	// readFails counts the reads that failed in a row. alerted says an alert of this loop may be open: true at the start, so
	// that what an earlier process raised is ended by the first good step.
	readFails int
	alerted   bool
	// reason is the reason of the alert this process raised last and has not ended; "" when it knows of none.
	reason nodesReason
}

// newNodesFile builds the loop, or nil outside production when the directory is not there: a dev or test run has no host
// firewall. Production always has the loop, so a missing mount is an alert and not a quiet absence.
func newNodesFile(env Env, dir string, st *store.Store, log *slog.Logger) *nodesFile {
	if env != EnvProduction && !hostfw.Present(dir) {
		return nil
	}
	return &nodesFile{dir: dir, lab: netclass.AllowPrivatePairAddrs, st: st, log: log, now: appclock.Now, alerted: true}
}

// Run writes the file now and then looks again every nodesFileEvery, until ctx ends.
func (n *nodesFile) Run(ctx context.Context) error {
	t := time.NewTicker(nodesFileEvery)
	defer t.Stop()
	for {
		n.step(ctx)
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
	}
}

// step is one look: read the rows, build the file, write it when it changed or is nearly a minute old. A file that cannot be
// built or written leaves the one that is there; a file Build had to leave something out of is written and the alert says
// why. A store error carries no driver detail and a file error names a fixed path; the log says which step failed and
// nothing more.
func (n *nodesFile) step(ctx context.Context) {
	var nodes []hostfw.Node
	var enrols []hostfw.Enrolment
	err := n.st.WithGlobal(ctx, store.TxOpts{ReadOnly: true}, func(g store.GlobalTx) error {
		var err error
		nodes, enrols, err = g.HostFirewallRows()
		return err
	})
	if err != nil {
		if ctx.Err() != nil {
			return
		}
		n.log.Warn("node file: the rows were not read")
		if n.readFails++; n.readFails >= nodesReadFailures {
			n.raise(ctx, nodesRead)
		}
		return
	}
	n.readFails = 0

	now := n.now()
	f, err := hostfw.Build(nodes, enrols, now, n.lab)
	if errors.Is(err, hostfw.ErrTooMany) {
		n.raise(ctx, nodesTooMany)
		return
	}
	// Any other error names what is left out of a file that is still to be written.
	var left nodesReason
	switch {
	case errors.Is(err, hostfw.ErrSourcesCut):
		left = nodesTooMany
	case errors.Is(err, hostfw.ErrProxySource):
		left = nodesProxySource
	}
	b, err := hostfw.Marshal(f)
	if err != nil { // a set or the whole file over the reader's limit
		n.raise(ctx, nodesTooMany)
		return
	}
	f.WrittenAt = time.Time{}
	content, err := hostfw.Marshal(f)
	if err != nil {
		n.raise(ctx, nodesTooMany)
		return
	}
	if err := n.put(content, b, now); err != nil {
		n.raise(ctx, nodesWrite)
		return
	}
	if left != "" {
		n.raise(ctx, left)
		return
	}
	n.clear(ctx)
}

// put writes b, whose content without written_at is content, when that content is new, when the file written last is
// nearly a minute old and when no regular file stands there.
func (n *nodesFile) put(content, b []byte, now time.Time) error {
	// The age is of the wall clock, which written_at is judged by. A clock stepped backwards (chrony does) would make it
	// negative and the file look new for as long as the step.
	age := now.Sub(n.wroteAt)
	if bytes.Equal(content, n.last) && age >= 0 && age < nodesFileRewrite && hostfw.Intact(n.dir) {
		return nil
	}
	if err := hostfw.WriteFile(n.dir, b); err != nil {
		// Written again at the next step whatever the rows say, so the alert ends only when a write has worked.
		n.wroteAt = time.Time{}
		return err
	}
	// Round(0) drops the monotonic reading of time.Now, under which Sub would not see a step of the clock at all.
	n.last, n.wroteAt = content, now.Round(0)
	return nil
}

// raise opens host_firewall for this loop, once for each reason. The database keeps one open alert of a kind and key and
// AlertOnce leaves that one as it is, so a new reason ends the open alert first: else a source that is left out, which can
// stand for good, would hide that the file is no longer written. The first raise of a process ends it too, since the
// worker cannot read the reason an earlier process left there.
func (n *nodesFile) raise(ctx context.Context, reason nodesReason) {
	n.alerted = true
	params, err := closed.NewParams(nodesAlert{Reason: reason})
	if err != nil {
		return
	}
	key := closed.NewKey(nodesScopeFile)
	changed := reason != n.reason
	var raised bool
	err = n.st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		if changed {
			if _, err := g.WorkerAlertClose("host_firewall", key); err != nil {
				return err
			}
		}
		var err error
		raised, err = g.AlertOnce("critical", "host_firewall", key, params)
		return err
	})
	switch {
	case err != nil:
		if ctx.Err() == nil {
			n.log.Warn("node file: the alert was not written", logattr.Enum("reason", reason))
		}
	default:
		n.reason = reason
		// raised with no change is an alert an operator acknowledged while its condition stood.
		if raised {
			n.log.Warn("node file alert raised", logattr.Enum("reason", reason))
		}
	}
}

// clear ends the alert after a good step. A failed close is tried again at the next one.
func (n *nodesFile) clear(ctx context.Context) {
	if !n.alerted {
		return
	}
	err := n.st.WithGlobal(ctx, store.TxOpts{}, func(g store.GlobalTx) error {
		_, err := g.WorkerAlertClose("host_firewall", closed.NewKey(nodesScopeFile))
		return err
	})
	if err == nil {
		n.alerted, n.reason = false, ""
	}
}

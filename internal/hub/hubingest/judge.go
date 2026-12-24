package hubingest

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"google.golang.org/protobuf/proto"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/names"
	"github.com/Kup1ng/CtrlZ-Shared/spool"
	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubwal"
	"github.com/Kup1ng/CtrlZ-Panel/internal/safego"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// errTransient is a judging that could not finish for a reason that is not the record's (Postgres was not there to write a gap): the
// record stays pending and is judged again, and nothing is lost.
var errTransient = errors.New("hubingest: judging waits")

func idOf(b []byte) uuid.UUID {
	var u uuid.UUID
	if len(b) == 16 {
		copy(u[:], b)
	}
	return u
}

// setIPv6 stores the column form of a source address in dst: a 16-byte address as it is, a 4-byte one as the IPv4-mapped form, none as ::.
// It writes through a pointer so that no function takes or returns the array by value.
func setIPv6(dst *[16]byte, b []byte) {
	*dst = [16]byte{}
	switch len(b) {
	case 16:
		copy(dst[:], b)
	case 4:
		dst[10], dst[11] = 0xff, 0xff
		copy(dst[12:], b)
	}
}

// openers opens batches with spool_key, then spool_key_prev (5.4). One mutex admits one opening at a time over both streams: the walk
// and the decoders are bounded in memory (4 MiB plaintext, one row) and so are the number of them at once.
type openers struct {
	cur, prev *spool.Opener
}

func (in *Ingest) openers() (*openers, error) {
	in.openMu.Lock()
	defer in.openMu.Unlock()
	if in.ops != nil {
		return in.ops, nil
	}
	cur, err := spool.NewOpener(in.cfg.SpoolKey.Reveal())
	if err != nil {
		return nil, err
	}
	o := &openers{cur: cur}
	if !in.cfg.SpoolKeyPrev.IsZero() {
		if o.prev, err = spool.NewOpener(in.cfg.SpoolKeyPrev.Reveal()); err != nil {
			return nil, err
		}
	}
	in.ops = o
	return o, nil
}

// reason keys, counted by reason with no name and no tenant (5.4).
const (
	rInvalid  = "row_invalid"
	rPair     = "row_pair"
	rDay      = "row_day"
	rNoTenant = "row_no_endpoint"
	rStatus   = "row_tenant_status"
	rLevel    = "row_level"
	rExpired  = "row_expired"
	rFloor    = "row_floor"
	rCeiling  = "row_ceiling"
	rNoOpen   = "batch_not_opened"
	rSkipped  = "record_skipped"
)

// judge is one judging pass over the records of a piece. It holds what the rules read at one instant, so a piece is judged by one set of
// maps and says which (maps_at).
type judge struct {
	in   *Ingest
	now  time.Time
	maps *Maps
	// restoredAt is when a restore wrote the log anew, while restored says that is recent.
	restoredAt time.Time
	restored   bool
	// tried is set once a miss has asked for a refresh in this pass.
	tried bool
	// low is whether the ClickHouse disk was low when the pass began. The log ceilings of the whole piece are asked with it, so a piece made
	// ahead can be asked whether it was judged under the state of now (5.4 One piece ahead item 4).
	low bool
	// opened is the time spent decoding envelopes and opening batches, for the STAGES lines (stages.go).
	opened time.Duration
}

func (in *Ingest) newJudge() *judge {
	j := &judge{in: in, now: in.cfg.Now(), maps: in.cfg.Maps.Current(), low: in.diskLow.Load()}
	j.restoredAt, j.restored = in.cfg.View.Restarted(j.now)
	return j
}

// beforeRestore says whether what the pair rule refuses, of the time at (unix seconds), is to be recorded as lost: a node kept it
// while the panel was down and served it under a membership that the restore may not have brought back (p5-analytics 5.4). Only the
// time before the log was written anew counts, and only for a day after it. It is no general rule: a client that keeps the address
// of a node that lost its Endpoint would otherwise mark that node's periods as partial for ever.
func (j *judge) beforeRestore(at int64) bool { return j.restored && at < j.restoredAt.Unix() }

// loseToRestore records the five-minute buckets from start as lost for the node and tells the admin. The alerter says it at most once
// an hour for a node.
func (j *judge) loseToRestore(node uuid.UUID, start int64, window uint32, p *pieceBuilder) {
	added := false
	for _, b := range gapBuckets(start-start%wire.CounterWindowShort, window) {
		added = p.lose(node, b) || added
	}
	if added {
		j.in.alert.fire("warning", store.HubAlertIngestRefusedAfterRestore, node.String())
	}
}

// refusedByPair counts a row or a count of an Endpoint that the node may not report for, of the time at, and records the loss when a
// restore is why. An Endpoint that the view does not hold at all gets no gap: it was deleted, or it was made after the backup and went
// with the restore, and there is no account left to tell that something is missing from it.
func (j *judge) refusedByPair(node, ep uuid.UUID, at int64, window uint32, p *pieceBuilder) {
	p.refuse(rPair, 1)
	if !j.beforeRestore(at) {
		return
	}
	if _, known := j.in.cfg.View.TopLevel(ep); known {
		j.loseToRestore(node, at, window, p)
	}
}

// tenantOf finds the tenant of an Endpoint. A miss refreshes the maps once in a while (at most every 5 s), because a new Endpoint's
// first rows would otherwise wait for the 30 s tick.
func (j *judge) tenantOf(ctx context.Context, ep uuid.UUID) (uuid.UUID, bool) {
	if t, ok := j.maps.Endpoints[ep]; ok {
		return t, true
	}
	if !j.tried {
		j.tried = true
		if j.in.cfg.Maps.RefreshOnMiss(ctx) {
			j.maps = j.in.cfg.Maps.Current()
			t, ok := j.maps.Endpoints[ep]
			return t, ok
		}
	}
	return uuid.Nil, false
}

func tenantLive(t TenantInfo) bool { return t.Status == "active" || t.Status == "suspended" }

// open runs fn, an opening of one batch, under the one opening mutex with the record's position written first and cleared after, and
// under recover: a panic is a batch that does not open.
func (in *Ingest) opening(stream streamKind, node uuid.UUID, at hubwal.Pos, fn func(o *openers) error) (err error) {
	o, err := in.openers()
	if err != nil {
		return err
	}
	in.openMu.Lock()
	defer in.openMu.Unlock()
	in.markOpening(stream, node, at)
	defer in.clearOpening()
	if safego.Run(in.cfg.Log, unitOpen, func() { err = fn(o) }) {
		return errors.New("hubingest: an opening panicked")
	}
	return err
}

// openWith tries the current key, then the previous one when the first says the key is wrong.
func openWith[T any](o *openers, f func(*spool.Opener) (T, error)) (T, error) {
	v, err := f(o.cur)
	if err != nil && errors.Is(err, spool.ErrOpen) && o.prev != nil {
		return f(o.prev)
	}
	return v, err
}

// The file `opening` (5.4): the position of the record being opened, put there by one pwrite that outlives a killed process without an
// fsync, and cleared when the opening returns. A start that finds it set adds an attempt for that record.
const openingLen = 1 + 1 + 16 + 8 + 8

func (in *Ingest) markOpening(stream streamKind, node uuid.UUID, at hubwal.Pos) {
	if in.openFile == nil {
		return
	}
	var b [openingLen]byte
	b[0], b[1] = 1, byte(stream)
	copy(b[2:18], node[:])
	binary.BigEndian.PutUint64(b[18:26], at.Seg)
	binary.BigEndian.PutUint64(b[26:34], uint64(at.Off))
	_, _ = in.openFile.WriteAt(b[:], 0)
}

func (in *Ingest) clearOpening() {
	if in.openFile != nil {
		_, _ = in.openFile.WriteAt([]byte{0}, 0)
	}
}

func attemptKey(stream streamKind, node uuid.UUID, at hubwal.Pos) string {
	return fmt.Sprintf("%s/%s/%d/%d", stream.name(), node, at.Seg, at.Off)
}

// noteOpening runs at start: it finds the file `opening`, adds an attempt for the record it names, and opens the file for the run.
func (in *Ingest) noteOpening() {
	path := join(in.cfg.Dir, "opening")
	if raw, err := os.ReadFile(path); err == nil && len(raw) >= openingLen && raw[0] == 1 {
		stream := streamKind(raw[1])
		node := idOf(raw[2:18])
		at := hubwal.Pos{Seg: binary.BigEndian.Uint64(raw[18:26]), Off: int64(binary.BigEndian.Uint64(raw[26:34]))}
		_ = in.cp.update(func(d *cpFile) {
			if d.Attempts == nil {
				d.Attempts = map[string]int{}
			}
			d.Attempts[attemptKey(stream, node, at)]++
		})
		in.st.add("opening_killed", 1)
	}
	if err := os.WriteFile(path, make([]byte, openingLen), 0o600); err != nil {
		return
	}
	f, err := os.OpenFile(path, os.O_RDWR, 0)
	if err == nil {
		in.openFile = f
	}
}

// attempts is how many starts died in the opening of the record at a position.
func (in *Ingest) attempts(stream streamKind, node uuid.UUID, at hubwal.Pos) (n int) {
	in.cp.read(func(d *cpFile) { n = d.Attempts[attemptKey(stream, node, at)] })
	return n
}

// logBatch judges one stored log batch and adds its good rows to the piece. A batch that does not open is dropped whole.
func (j *judge) logBatch(ctx context.Context, node uuid.UUID, at hubwal.Pos, rec *hubwal.Record, p *pieceBuilder) error {
	in := j.in
	var b telemetryv1.LogBatch
	from := in.stages.now()
	err := proto.Unmarshal(rec.Batch, &b)
	if err == nil {
		err = wire.ValidateLogBatch(&b)
	}
	j.opened += in.stages.since(from)
	if err != nil {
		p.refuse(rNoOpen, int(b.GetCount()))
		return nil
	}
	if in.attempts(streamLogs, node, at) >= in.cfg.MaxOpeningTry {
		p.refuse(rSkipped, int(b.Count))
		return nil
	}
	p.charge(node, int(b.Count))
	var logs *spool.Logs
	from = in.stages.now()
	err = in.opening(streamLogs, node, at, func(o *openers) (err error) {
		logs, err = openWith(o, func(op *spool.Opener) (*spool.Logs, error) { return op.OpenLogs(&b) })
		return err
	})
	j.opened += in.stages.since(from)
	if err != nil {
		p.refuse(rNoOpen, int(b.Count))
		in.alert.fire("warning", store.HubAlertLogBatchRefused, node.String())
		return nil
	}
	nowS := j.now.Unix()
	var day int64
	first := true
	h := sha256.Sum256(append(append([]byte{}, node[:]...), binary.BigEndian.AppendUint64(nil, b.BatchId)...))
	base := binary.BigEndian.Uint64(h[:8]) >> 17 << 17
	for i := 0; logs.Next(); i++ {
		row := logs.Row()
		if first {
			day, first = row.Ts/dayLen, false
		}
		in.judgeLogRow(ctx, j, node, row, i, base, day, nowS, p)
	}
	if logs.Err() != nil {
		// Cannot happen after a successful open (it decodes every row once); if it does, the rows already taken are kept and counted.
		p.refuse(rNoOpen, int(b.Count))
	}
	return nil
}

func (in *Ingest) judgeLogRow(ctx context.Context, j *judge, node uuid.UUID, row *telemetryv1.LogRow, i int, base uint64, day, nowS int64, p *pieceBuilder) {
	if wire.ValidateLogRow(row, nowS) != nil {
		p.refuse(rInvalid, 1)
		return
	}
	ep := idOf(row.EndpointId)
	if !in.cfg.View.Allowed(ep, node, j.now) {
		j.refusedByPair(node, ep, row.Ts, wire.CounterWindowShort, p)
		return
	}
	if row.Ts/dayLen != day {
		p.refuse(rDay, 1)
		return
	}
	tenant, ok := j.tenantOf(ctx, ep)
	if !ok {
		p.refuse(rNoTenant, 1)
		return
	}
	ti := j.maps.Tenants[tenant]
	if !tenantLive(ti) {
		p.refuse(rStatus, 1)
		return
	}
	if lvl, ok := in.cfg.View.Level(ep, row.ClientId); !ok || lvl != commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL {
		p.refuse(rLevel, 1)
		return
	}
	if row.Ts < nowS-int64(ti.RawRetentionDay)*dayLen {
		p.refuse(rExpired, 1)
		return
	}
	if fl := j.maps.Floor(tenant, ep, true); !fl.IsZero() && row.Ts < fl.Unix() {
		p.refuse(rFloor, 1)
		return
	}
	qn, err := names.FromCanonicalWire(row.QnameWire)
	if err != nil {
		p.refuse(rInvalid, 1)
		return
	}
	qname := qn.String()
	// The names are decoded before the ceilings are asked, because a row past the split budget pays for them as they are stored.
	stored := len(qname)
	// Made to its length at once: grown by append, a chain of 33 names would hold the headers of 64 (heldBytes counts 33).
	var chain []string
	if len(row.CnameChain) > 0 {
		chain = make([]string, 0, len(row.CnameChain))
	}
	for _, c := range row.CnameChain {
		cn, err := names.FromCanonicalWire(c)
		if err != nil {
			p.refuse(rInvalid, 1)
			return
		}
		s := cn.String()
		chain, stored = append(chain, s), stored+len(s)
	}
	udp := row.Protocol == commonv1.Protocol_PROTOCOL_UDP
	v := in.caps.logCharge(p.caps, logAsk{
		node: node, tenant: tenant, endpoint: ep, day: day, ceiling: ti.LogRowsPerDay, cost: uint32(wire.LogRowCost(row)), names: stored,
		udp: udp, low: j.low,
	})
	if v.refused {
		p.refuse(rCeiling, 1)
		return
	}
	ref, _ := wire.ParseDecisionRef(string(row.DecisionRef)) // validated above
	ts := row.Ts
	if ts > nowS {
		ts = nowS // a clock up to five minutes ahead stamps the hub's time
	}
	r := rawRow{
		tenant: tenant, endpoint: ep, client: idOf(row.ClientId), profile: idOf(row.ProfileId), profile2: idOf(row.Profile2Id),
		window: idOf(row.ScheduleWindowId), node: node,
		ts: ts, rowID: base | uint64(i), configSeq: row.ConfigSeq, catalogVer: row.CatalogVersion,
		qname: qname, chain: chain, qtype: uint16(row.Qtype), rcode: uint16(row.Rcode),
		action: uint8(row.Action), stage: uint8(row.DecisionStage), refKind: uint8(ref.Kind), protocol: uint8(row.Protocol),
		decisionRef: string(row.DecisionRef), location: uint16(row.Location),
		sourceCountry: strings.ToUpper(row.SourceCountry), sourceASN: row.SourceAsn, answerCountry: strings.ToUpper(row.AnswerCountry), asn: row.Asn,
		trafficCat: knownCategory(row.TrafficCat), latencyUS: row.LatencyUs,
		ttlDays: uint8(ti.RawRetentionDay), ttlMonths: uint8(ti.AggMonths),
	}
	setIPv6(&r.sourceIP, row.SourceIp)
	switch {
	case !v.split:
		r.inDomains = rowNoSplit // no name is taken from the day's set for a row that is counted as "other" anyway
	case in.caps.inDomains(p.caps, node, tenant, day, v.before, qname, udp):
		r.inDomains = rowNamed
	default:
		r.inDomains = rowOtherName
	}
	p.addRaw(node, &r)
}

// counterBatch judges one stored sealed or lost CountersBatch. A lost marker writes a gap for each of its five-minute buckets, and a
// record that does not open or is skipped is treated as a lost marker of its window (5.4).
func (j *judge) counterBatch(ctx context.Context, node uuid.UUID, at hubwal.Pos, rec *hubwal.Record, p *pieceBuilder) error {
	in := j.in
	var b telemetryv1.CountersBatch
	from := in.stages.now()
	err := proto.Unmarshal(rec.Batch, &b)
	if err == nil {
		err = wire.ValidateCountersBatch(&b, j.now.Unix())
	}
	j.opened += in.stages.since(from)
	if err != nil || b.Lost == (len(b.Sealed) != 0) {
		p.refuse(rNoOpen, 1)
		return nil
	}
	if b.Lost {
		if !in.cfg.View.NodeInPair(node, j.now) {
			p.refuse(rPair, 1)
			// The node's own word that it lost a window of before the restore, from a node the restored membership has no pair for.
			if j.beforeRestore(b.BucketStart) {
				p.charge(node, len(gapBuckets(b.BucketStart, b.Window)))
				j.loseToRestore(node, b.BucketStart, b.Window, p)
			}
			return nil
		}
		g := gapReq{node: node, buckets: gapBuckets(b.BucketStart, b.Window)}
		p.gaps = append(p.gaps, g)
		p.charge(node, len(g.buckets)) // a marker stands for its windows' buckets, so a flood of them fills a piece
		return nil
	}
	lostWindow := func(why string) {
		p.refuse(why, 1)
		switch {
		case in.cfg.View.NodeInPair(node, j.now):
			p.gaps = append(p.gaps, gapReq{node: node, buckets: gapBuckets(b.BucketStart, b.Window)})
		case j.beforeRestore(b.BucketStart):
			j.loseToRestore(node, b.BucketStart, b.Window, p)
		}
	}
	if in.attempts(streamCounters, node, at) >= in.cfg.MaxOpeningTry {
		lostWindow(rSkipped)
		return nil
	}
	var cs *spool.Counters
	from = in.stages.now()
	err = in.opening(streamCounters, node, at, func(o *openers) (err error) {
		cs, err = openWith(o, func(op *spool.Opener) (*spool.Counters, error) { return op.OpenCounters(&b) })
		return err
	})
	j.opened += in.stages.since(from)
	if err != nil {
		lostWindow(rNoOpen)
		in.alert.fire("warning", store.HubAlertLogBatchRefused, node.String())
		return nil
	}
	p.charge(node, max(1, cs.Items())) // items, not records: a batch of thousands takes its share of the piece
	nowS := j.now.Unix()
	if b.BucketStart < nowS-wire.MaxSpoolAge {
		p.refuse(rExpired, cs.Items())
		return nil
	}
	day := b.BucketStart / dayLen
	for cs.Next() {
		if c := cs.Counter(); c != nil {
			in.judgeCounter(ctx, j, node, &b, c, nil, day, p)
		} else {
			in.judgeCounter(ctx, j, node, &b, nil, cs.Category(), day, p)
		}
	}
	return nil
}

func gapBuckets(start int64, window uint32) []time.Time {
	out := make([]time.Time, 0, window/wire.CounterWindowShort)
	for t := start; t < start+int64(window); t += wire.CounterWindowShort {
		out = append(out, time.Unix(t, 0).UTC())
	}
	return out
}

func (in *Ingest) judgeCounter(ctx context.Context, j *judge, node uuid.UUID, b *telemetryv1.CountersBatch, c *telemetryv1.Counter, g *telemetryv1.CategoryCounter, day int64, p *pieceBuilder) {
	var epRaw, clientRaw []byte
	if c != nil {
		epRaw, clientRaw = c.EndpointId, c.ClientId
	} else {
		epRaw = g.EndpointId
	}
	ep := idOf(epRaw)
	if !in.cfg.View.Allowed(ep, node, j.now) {
		j.refusedByPair(node, ep, b.BucketStart, b.Window, p)
		return
	}
	tenant, ok := j.tenantOf(ctx, ep)
	if !ok {
		p.refuse(rNoTenant, 1)
		return
	}
	ti := j.maps.Tenants[tenant]
	if !tenantLive(ti) {
		p.refuse(rStatus, 1)
		return
	}
	// The level of a count with a client is that client's; one with none (a category, or a counter past the client cap) is the highest
	// of the Endpoint's and its clients', because the node recorded it under the level of a client it no longer names (5.4).
	var lvl commonv1.AnalyticsLevel
	if len(clientRaw) != 0 {
		lvl, ok = in.cfg.View.Level(ep, clientRaw)
	} else {
		lvl, ok = in.cfg.View.TopLevel(ep)
	}
	if !ok || lvl < commonv1.AnalyticsLevel_ANALYTICS_LEVEL_SOME {
		p.refuse(rLevel, 1)
		return
	}
	if fl := j.maps.Floor(tenant, ep, false); !fl.IsZero() && b.BucketStart < fl.Unix() {
		p.refuse(rFloor, 1)
		return
	}
	pct := in.diskPct.Load()
	fold := in.caps.counterCharge(p.caps, node, tenant, day, in.diskLow.Load(), pct >= 0 && pct < DiskPausePct)
	ttl := uint8(ti.AggMonths)
	if c != nil {
		p.addCount(node, countRow{
			tenant: tenant, endpoint: ep, client: idOf(c.ClientId), profile: idOf(c.ProfileId), profile2: idOf(c.Profile2Id), node: node,
			ts: b.BucketStart, protocol: uint8(c.Protocol), action: uint8(c.Action), refusal: uint8(c.Refusal), ttlMonths: ttl,
			queries: c.Count, win: uint16(b.Window),
		}, fold)
		return
	}
	cat := knownCategory(g.TrafficCat)
	p.addCat(node, catRow{
		tenant: tenant, endpoint: ep, profile: idOf(g.ProfileId), profile2: idOf(g.Profile2Id), node: node,
		bucket: b.BucketStart, action: uint8(g.Action), trafficCat: cat, ttlMonths: ttl, queries: g.Count, win: uint16(b.Window),
	}, fold)
}

// refuse counts rows refused for a reason in the piece being judged, and the writer adds them to the stats when the checkpoint names the
// piece. The count has no name, no tenant and no node id; the alert of a batch that did not open is the one thing that names a node, and
// only by its id.
func (p *pieceBuilder) refuse(reason string, rows int) {
	p.refused[reason] += uint64(max(rows, 1))
}

// knownCategory is the traffic category as stored: SC 9.5 defines 0 Uncategorized, 1 to 20 native filter categories and 101 to 112 service
// categories, and what it does not define is written as 0, so a node cannot put a number of its own into a column the pages group by.
func knownCategory(c uint32) uint16 {
	if c <= 20 || c >= 101 && c <= 112 {
		return uint16(c)
	}
	return 0
}

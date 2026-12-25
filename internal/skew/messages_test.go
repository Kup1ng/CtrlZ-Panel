package skew_test

// The messages that cross between a panel and a node, each with the validator its receiver calls, a seed that passes it, and the mutants of
// the seed. Recording builds the seeds and judges the mutants with release N-1's code; the test judges the recorded ones with this tree's.

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"

	commonv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/common/v1"
	enrollv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/enroll/v1"
	hubv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/hub/v1"
	peerv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/peer/v1"
	policyv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/policy/v1"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	telemetryv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/telemetry/v1"
	"github.com/Kup1ng/CtrlZ-Shared/wire"
)

// seedNow is the receiver's clock of every check that asks for one, so a verdict does not move with the day the test runs.
const seedNow int64 = 1_800_000_000

type messageRecord struct {
	// Seed is the protobuf bytes release N-1 wrote, in hex.
	Seed     string   `json:"seed"`
	Accepted []string `json:"accepted"`
	Refused  []string `json:"refused"`
}

type messageKind struct {
	name  string
	new   func() proto.Message
	check func(proto.Message) error
	seed  func() proto.Message
}

func kind[M proto.Message](name string, newM func() M, check func(M) error, seed func() M) messageKind {
	return messageKind{
		name:  name,
		new:   func() proto.Message { return newM() },
		check: func(m proto.Message) error { return check(m.(M)) },
		seed:  func() proto.Message { return seed() },
	}
}

func fill(n int, v byte) []byte { return bytes.Repeat([]byte{v}, n) }

func nodeMessage(m *hubv1.NodeMessage) error { return wire.ValidateNodeMessage(m, seedNow) }

// Two nodes of different releases also talk to each other (grant_forward) while the rolling upgrade is between them, and the sealed rows of
// an upload (log_row) are read by whichever release the worker runs.
func messageKinds() []messageKind {
	newNode := func() *hubv1.NodeMessage { return &hubv1.NodeMessage{} }
	endpoint := func() *policyv1.EndpointRecord {
		return &policyv1.EndpointRecord{
			EndpointId: fill(16, 1), RidHash: fill(16, 2), DohTokenHash: fill(32, 3), PairId: fill(16, 4), AccountHash: fill(16, 6),
			AdminState: commonv1.AdminState_ADMIN_STATE_ENABLED, AnalyticsLevel: commonv1.AnalyticsLevel_ANALYTICS_LEVEL_FULL,
			Base:       &policyv1.StackRecord{Profile1Hash: fill(32, 5)},
			Authorized: []*commonv1.Prefix{{Addr: []byte{5, 160, 0, 0}, Bits: 16}},
		}
	}
	claim := func() *policyv1.ClaimRecord {
		return &policyv1.ClaimRecord{ClaimId: fill(16, 7), EndpointId: fill(16, 1), Prefix: &commonv1.Prefix{Addr: []byte{5, 160, 1, 0}, Bits: 24}}
	}
	return []messageKind{
		kind("node_config", func() *hubv1.NodeConfig { return &hubv1.NodeConfig{} }, wire.ValidateNodeConfig, func() *hubv1.NodeConfig {
			ip := []byte{10, 0, 0, 1}
			return &hubv1.NodeConfig{
				DnsBindIp: ip, DnsAdvertisedIp: ip, ProxyBindIp: ip, ProxyAdvertisedIp: ip,
				Zones: []string{"dns.ctrlz.test"}, Mode: commonv1.ResolveMode_RESOLVE_MODE_HYBRID,
				Upstreams:  []*hubv1.Upstream{{Id: fill(16, 1), Kind: commonv1.UpstreamKind_UPSTREAM_KIND_DOT, Address: "192.0.2.1:853", BootstrapIp: []byte{192, 0, 2, 1}, TimeoutMs: 1000}},
				GrantWidth: hubv1.GrantWidth_GRANT_WIDTH_CARRIER, ProbeUrls: []string{"http://a.test/generate_204"},
				XraySchemaVersion: "v26.11.9", BlockRootEpoch: fill(8, 1),
				XrayConfigs: []*hubv1.XrayConfig{{Id: fill(16, 2), Location: 3, Tag: "main-1", Enabled: true,
					FragmentJson: []byte(`{"outbounds":[]}`), AcceptedUnknown: []string{"outbounds[0].streamSettings.newKey"}}},
				RootChain:         [][]byte{{1, 2, 3}},
				WantedBundles:     []*hubv1.WantedBundle{{Kind: signv1.Kind_KIND_NODE, Version: 7}},
				NodeTargetVersion: 7,
			}
		}),
		kind("heartbeat", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_Heartbeat{Heartbeat: &hubv1.Heartbeat{
				BlobMajorMax: 1, NodeTime: seedNow, NodeVersion: "26.11.0", XrayVersion: "v26.11.9", UnboundVersion: "1.24.0",
				Qps: 10, CacheHitPermille: 500, AppliedSeq: 41, NodeConfigVersion: 3,
				XrayConfigs: []*hubv1.XrayConfigState{{Id: fill(16, 2), FragmentSha256: fill(32, 3),
					State: hubv1.XrayConfigStateKind_XRAY_CONFIG_STATE_KIND_APPLIED, Healthy: true, LatencyMs: 40}},
				Proxy:       &hubv1.ProxyState{Listening: true, OpenConnections: 12},
				Faults:      []hubv1.NodeFault{hubv1.NodeFault_NODE_FAULT_NFT_FAILED},
				XrayUpgrade: &hubv1.XrayUpgradeState{Fetched: "v26.11.9", Version: "v26.11.9", FailedIds: [][]byte{fill(16, 4)}},
				BindError:   hubv1.BindError_BIND_ERROR_DNS_FAILED,
				Bundles: []*hubv1.BundleReport{{Kind: signv1.Kind_KIND_NODE, Version: 7, InstalledVersion: 6,
					State: hubv1.BundleReportState_BUNDLE_REPORT_STATE_FETCHING}},
				NodeUpgrade: &hubv1.NodeUpgrade{Target: 7, State: hubv1.NodeUpgradeState_NODE_UPGRADE_STATE_REQUESTED},
				OsVersion:   "Ubuntu 24.04",
			}}}
		}),
		kind("apply_result", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_ApplyResult{ApplyResult: &hubv1.ApplyResult{Seq: 41, ApplyMs: 12}}}
		}),
		kind("quarantine_report", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_QuarantineReport{QuarantineReport: &hubv1.QuarantineReport{
				Scope: hubv1.Scope_SCOPE_ENTRY, Reason: "bad_magic", Section: "rules",
			}}}
		}),
		kind("revocation_ack", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_RevocationAck{RevocationAck: &hubv1.RevocationAck{RevSeq: 5}}}
		}),
		kind("acme_ack", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_AcmeAck{AcmeAck: &hubv1.AcmeAck{TokenId: []byte("token-1")}}}
		}),
		kind("learned_ip", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_LearnedIp{LearnedIp: &hubv1.LearnedIP{
				EndpointId: fill(16, 1), SourceIp: []byte{5, 160, 1, 2}, Protocol: commonv1.Protocol_PROTOCOL_DOH, ObservedAt: seedNow,
			}}}
		}),
		kind("unblock_request", newNode, nodeMessage, func() *hubv1.NodeMessage {
			return &hubv1.NodeMessage{Body: &hubv1.NodeMessage_BlockUnblockRequest{BlockUnblockRequest: &hubv1.BlockUnblockRequest{
				EndpointId: fill(16, 1), ProfileId: fill(16, 2), QnameWire: []byte("\x07example\x03com\x00"), Message: "please", At: seedNow,
			}}}
		}),
		kind("role_hold", func() *hubv1.RoleHold { return &hubv1.RoleHold{} }, wire.ValidateRoleHold, func() *hubv1.RoleHold {
			return &hubv1.RoleHold{Held: true, RoleAddrsSha256: fill(32, 9)}
		}),
		kind("free_dns_off", func() *hubv1.FreeDnsOff { return &hubv1.FreeDnsOff{} }, wire.ValidateFreeDnsOff, func() *hubv1.FreeDnsOff {
			return &hubv1.FreeDnsOff{Version: 2}
		}),
		kind("cert_bundle", func() *hubv1.CertBundle { return &hubv1.CertBundle{} }, wire.ValidateCertBundle, func() *hubv1.CertBundle {
			return &hubv1.CertBundle{Kind: signv1.Kind_KIND_CERTS, WrappedKey: []byte{1}, ChainPem: []byte{2}, NotAfter: 1,
				Use: hubv1.CertUse_CERT_USE_BLOCK_INTERMEDIATE, AccountHash: fill(16, 1), BlockRootEpoch: fill(8, 2)}
		}),
		kind("enroll_request", func() *enrollv1.EnrollRequest { return &enrollv1.EnrollRequest{} }, wire.ValidateEnrollFreeAddrs, func() *enrollv1.EnrollRequest {
			return &enrollv1.EnrollRequest{}
		}),
		kind("config_entry", func() *policyv1.ConfigEntry { return &policyv1.ConfigEntry{} }, wire.ValidateEntry, func() *policyv1.ConfigEntry {
			return &policyv1.ConfigEntry{
				Seq: 1, Class: commonv1.EntryClass_ENTRY_CLASS_POLICY, PrevHash: fill(32, 0), CreatedAt: seedNow,
				PutBlobs:     []*policyv1.BlobRef{{Hash: fill(32, 5), Size: 1000, Kind: policyv1.BlobKind_BLOB_KIND_PROFILE}},
				PutEndpoints: []*policyv1.EndpointRecord{endpoint()},
				PutClaims:    []*policyv1.ClaimRecord{claim()},
				FreeDns:      &policyv1.FreeDns{Enabled: true, Qps: 100, Version: 1},
			}
		}),
		kind("endpoint", func() *policyv1.EndpointRecord { return &policyv1.EndpointRecord{} }, wire.ValidateEndpoint, endpoint),
		kind("claim", func() *policyv1.ClaimRecord { return &policyv1.ClaimRecord{} }, wire.ValidateClaim, claim),
		kind("revocation", func() *policyv1.Revocation { return &policyv1.Revocation{} }, wire.ValidateRevocation, func() *policyv1.Revocation {
			return &policyv1.Revocation{RevSeq: 4, Kind: policyv1.RevocationKind_REVOCATION_KIND_ENDPOINT, Ids: [][]byte{fill(16, 1)}}
		}),
		kind("block_page", func() *policyv1.BlockPage { return &policyv1.BlockPage{} }, wire.ValidateBlockPage, func() *policyv1.BlockPage {
			return &policyv1.BlockPage{Title: "Blocked", Message: "Ask the owner.", ProfileId: fill(16, 2),
				UnblockMode: policyv1.UnblockMode_UNBLOCK_MODE_URL, UnblockUrl: "https://example.com/ask"}
		}),
		kind("block_key_request", func() *hubv1.BlockKeyRequest { return &hubv1.BlockKeyRequest{} }, wire.ValidateBlockKeyRequest, func() *hubv1.BlockKeyRequest {
			return &hubv1.BlockKeyRequest{EndpointId: fill(16, 1)}
		}),
		kind("domain_test", func() *hubv1.DomainTest { return &hubv1.DomainTest{} }, wire.ValidateDomainTest, func() *hubv1.DomainTest {
			return &hubv1.DomainTest{TestId: fill(16, 1), EndpointId: fill(16, 2), ClientLabel: "kid-tv", QnameWire: []byte("\x07example\x03com\x00"), Qtype: 1, SourceIp: []byte{5, 160, 0, 1}}
		}),
		kind("domain_test_result", func() *hubv1.DomainTestResult { return &hubv1.DomainTestResult{} }, wire.ValidateDomainTestResult, func() *hubv1.DomainTestResult {
			return &hubv1.DomainTestResult{TestId: fill(16, 1), Rd: true, Ra: true, Action: commonv1.Action_ACTION_BLOCK, Stage: commonv1.Stage_STAGE_FILTER,
				DecisionRef: "filter:1", Slot: 1, Location: 3, Flags: []string{"one"}, ConfigSeq: 41,
				Answers: []*hubv1.DomainTestAnswer{{Type: "A", Ttl: 60, Data: "192.0.2.1"}},
				Trace:   []*hubv1.DomainTestTrace{{Level: 1, Stage: commonv1.Stage_STAGE_FILTER, Slot: 1, Hit: true, Detail: "filter"}}}
		}),
		kind("pair_table", func() *policyv1.PairTable { return &policyv1.PairTable{} }, wire.ValidatePairTablePush, func() *policyv1.PairTable {
			return &policyv1.PairTable{Version: 1, GlobalPairId: fill(16, 0xA1),
				Nodes: []*policyv1.NodeEntry{
					{NodeId: fill(16, 1), DnsIp: []byte{5, 160, 0, 1}, ProxyIp: []byte{5, 160, 0, 2}, SpkiSha256: fill(32, 1), Slot: 1},
					{NodeId: fill(16, 2), DnsIp: []byte{5, 160, 1, 1}, ProxyIp: []byte{5, 160, 1, 2}, SpkiSha256: fill(32, 2), Slot: 2},
				},
				Pairs: []*policyv1.Pair{{PairId: fill(16, 0xA1), Primary: fill(16, 1), Fallback: fill(16, 2)}},
			}
		}),
		kind("grant_forward", func() *peerv1.GrantForward { return &peerv1.GrantForward{} },
			func(g *peerv1.GrantForward) error { return wire.ValidateGrantForward(g, seedNow) }, func() *peerv1.GrantForward {
				return &peerv1.GrantForward{GrantId: fill(16, 1), EndpointId: fill(16, 2), SourcePrefix: []byte{5, 160, 0, 1, 32},
					NameWire: []byte("\x07example\x03com\x00"), Location: 3, GrantKind: 1, ExpiresAt: seedNow + 3600, SenderConfigSeq: 41, ClientHash: fill(16, 3)}
			}),
		kind("log_batch", func() *telemetryv1.LogBatch { return &telemetryv1.LogBatch{} }, wire.ValidateLogBatch, func() *telemetryv1.LogBatch {
			return &telemetryv1.LogBatch{BatchId: 1, Count: 1, EphemeralPub: fill(32, 1), Sealed: []byte{1}}
		}),
		kind("log_row", func() *telemetryv1.LogRow { return &telemetryv1.LogRow{} },
			func(r *telemetryv1.LogRow) error { return wire.ValidateLogRow(r, seedNow) }, func() *telemetryv1.LogRow {
				return &telemetryv1.LogRow{Ts: seedNow, EndpointId: fill(16, 1), ClientId: fill(16, 2), ProfileId: fill(16, 3),
					QnameWire: []byte("\x07example\x03com\x00"), Qtype: 1, Protocol: commonv1.Protocol_PROTOCOL_DOH, Action: commonv1.Action_ACTION_BLOCK,
					DecisionStage: commonv1.Stage_STAGE_FILTER, DecisionRef: []byte("filter:1"), Location: 3, SourceIp: []byte{5, 160, 0, 1},
					SourceCountry: "IR", AnswerCountry: "us", CnameChain: [][]byte{[]byte("\x07example\x03com\x00")}}
			}),
		kind("counters_batch", func() *telemetryv1.CountersBatch { return &telemetryv1.CountersBatch{} },
			func(b *telemetryv1.CountersBatch) error { return wire.ValidateCountersBatch(b, seedNow) }, func() *telemetryv1.CountersBatch {
				return &telemetryv1.CountersBatch{BatchId: 1, BucketStart: seedNow, Window: wire.CounterWindowShort, EphemeralPub: fill(32, 1), Sealed: []byte{1}}
			}),
		kind("activity_batch", func() *telemetryv1.ActivityBatch { return &telemetryv1.ActivityBatch{} },
			func(b *telemetryv1.ActivityBatch) error { return wire.ValidateActivityBatch(b, seedNow) }, func() *telemetryv1.ActivityBatch {
				return &telemetryv1.ActivityBatch{BatchId: 1, DroppedEndpoints: [][]byte{fill(16, 4)}, Entries: []*telemetryv1.ActivityEntry{
					{EndpointId: fill(16, 1), ClientLabel: "phone", ClaimId: fill(16, 2), Protocol: commonv1.Protocol_PROTOCOL_DOH,
						FirstSeenBucket: seedNow - 300, LastSeenBucket: seedNow}}}
			}),
		kind("ack", func() *telemetryv1.Ack { return &telemetryv1.Ack{} }, wire.ValidateAck, func() *telemetryv1.Ack {
			return &telemetryv1.Ack{BatchId: 3, Durable: true}
		}),
	}
}

type mutant struct {
	id    string
	apply func(protoreflect.Message)
}

// mutants lists one-field changes of m: every field of the message and of the messages inside it (the first item of a list), each cleared,
// and set to values around the usual edges of a validator.
func mutants(m protoreflect.Message) []mutant {
	var out []mutant
	var walk func(m protoreflect.Message, prefix string, to func(protoreflect.Message) protoreflect.Message, depth int)
	walk = func(m protoreflect.Message, prefix string, to func(protoreflect.Message) protoreflect.Message, depth int) {
		fields := m.Descriptor().Fields()
		for i := range fields.Len() {
			fd := fields.Get(i)
			path := prefix + string(fd.Name())
			add := func(op string, f func(protoreflect.Message)) {
				out = append(out, mutant{path + ":" + op, func(root protoreflect.Message) { f(to(root)) }})
			}
			if m.Has(fd) {
				add("clear", func(at protoreflect.Message) { at.Clear(fd) })
			}
			switch {
			case fd.IsMap():
			case fd.IsList():
				n := m.Get(fd).List().Len()
				if n == 0 {
					if fd.Message() == nil {
						for _, v := range values(fd, m.NewField(fd).List().NewElement()) {
							add("one "+v.op, func(at protoreflect.Message) { at.Mutable(fd).List().Append(v.v) })
						}
					}
					continue
				}
				for _, times := range []int{2, 3, 9, 65, 1025} {
					add("times "+strconv.Itoa(times), func(at protoreflect.Message) {
						l := at.Mutable(fd).List()
						first := l.Get(0)
						for l.Len() < times {
							l.Append(first)
						}
					})
				}
				if fd.Message() != nil {
					if depth < 3 {
						walk(m.Get(fd).List().Get(0).Message(), path+".0.", func(root protoreflect.Message) protoreflect.Message {
							return to(root).Mutable(fd).List().Get(0).Message()
						}, depth+1)
					}
					continue
				}
				for _, v := range values(fd, m.Get(fd).List().Get(0)) {
					add("item "+v.op, func(at protoreflect.Message) { at.Mutable(fd).List().Set(0, v.v) })
				}
			case fd.Message() != nil:
				if !m.Has(fd) {
					add("empty", func(at protoreflect.Message) { at.Mutable(fd) })
				} else if depth < 3 {
					walk(m.Get(fd).Message(), path+".", func(root protoreflect.Message) protoreflect.Message {
						return to(root).Mutable(fd).Message()
					}, depth+1)
				}
			default:
				for _, v := range values(fd, m.Get(fd)) {
					add(v.op, func(at protoreflect.Message) { at.Set(fd, v.v) })
				}
			}
		}
	}
	walk(m, "", func(root protoreflect.Message) protoreflect.Message { return root }, 0)
	return out
}

type value struct {
	op string
	v  protoreflect.Value
}

// values are the replacements of one scalar. cur is what the seed holds, for the steps around it.
func values(fd protoreflect.FieldDescriptor, cur protoreflect.Value) []value {
	var out []value
	add := func(op string, v protoreflect.Value) { out = append(out, value{op, v}) }
	numbers := []uint64{0, 1, 2, 3, 100, 101, 1000, 1001, 65535, 65536, 1 << 20, 1<<26 + 1, 1<<31 - 1}
	switch fd.Kind() {
	case protoreflect.BoolKind:
		add("false", protoreflect.ValueOfBool(false))
		add("true", protoreflect.ValueOfBool(true))
	case protoreflect.EnumKind:
		vs := fd.Enum().Values()
		top := protoreflect.EnumNumber(0)
		for i := range vs.Len() {
			n := vs.Get(i).Number()
			top = max(top, n)
			add("="+strconv.Itoa(int(n)), protoreflect.ValueOfEnum(n))
		}
		// One past the last value is what a release refuses until it defines it.
		add("=top+1", protoreflect.ValueOfEnum(top+1))
		add("=-1", protoreflect.ValueOfEnum(-1))
	case protoreflect.Int32Kind, protoreflect.Sint32Kind, protoreflect.Sfixed32Kind:
		add("=-1", protoreflect.ValueOfInt32(-1))
		for _, n := range numbers {
			add("="+strconv.FormatUint(n, 10), protoreflect.ValueOfInt32(int32(n)))
		}
	case protoreflect.Uint32Kind, protoreflect.Fixed32Kind:
		for _, n := range append([]uint64{math.MaxUint32}, numbers...) {
			add("="+strconv.FormatUint(n, 10), protoreflect.ValueOfUint32(uint32(n)))
		}
	case protoreflect.Int64Kind, protoreflect.Sint64Kind, protoreflect.Sfixed64Kind:
		add("=-1", protoreflect.ValueOfInt64(-1))
		for _, n := range append([]uint64{1 << 53, 1<<53 + 1, math.MaxInt64}, numbers...) {
			add("="+strconv.FormatUint(n, 10), protoreflect.ValueOfInt64(int64(n)))
		}
		add("+3600", protoreflect.ValueOfInt64(cur.Int()+3600))
		add("+90000000", protoreflect.ValueOfInt64(cur.Int()+90_000_000))
	case protoreflect.Uint64Kind, protoreflect.Fixed64Kind:
		for _, n := range append([]uint64{1 << 53, 1<<53 + 1, math.MaxUint64}, numbers...) {
			add("="+strconv.FormatUint(n, 10), protoreflect.ValueOfUint64(n))
		}
	case protoreflect.BytesKind:
		for _, n := range []int{0, 1, 4, 5, 8, 15, 16, 17, 31, 32, 33, 64, 65, 4<<10 + 1, 64<<10 + 1} {
			add(fmt.Sprintf("len %d", n), protoreflect.ValueOfBytes(fill(n, 1)))
		}
		if n := len(cur.Bytes()); n > 0 {
			add("longer", protoreflect.ValueOfBytes(append(bytes.Clone(cur.Bytes()), 0)))
			add("shorter", protoreflect.ValueOfBytes(bytes.Clone(cur.Bytes()[:n-1])))
		}
	case protoreflect.StringKind:
		add("empty", protoreflect.ValueOfString(""))
		add("a", protoreflect.ValueOfString("a"))
		add("control", protoreflect.ValueOfString("a\x01"))
		add("space", protoreflect.ValueOfString("a b"))
		add("persian", protoreflect.ValueOfString("\u0633\u0644\u0627\u0645"))
		add("longer", protoreflect.ValueOfString(cur.String()+"a"))
		for _, n := range []int{33, 65, 129, 257, 501, 1001, 4097} {
			add(fmt.Sprintf("len %d", n), protoreflect.ValueOfString(strings.Repeat("a", n)))
		}
	}
	return out
}

// judgeSeeds builds every seed and records the verdict of the compiled validators on each mutant.
func judgeSeeds() (map[string]*messageRecord, error) {
	out := map[string]*messageRecord{}
	for _, k := range messageKinds() {
		seed := k.seed()
		if err := k.check(seed); err != nil {
			return nil, fmt.Errorf("the seed of %s is refused: %w", k.name, err)
		}
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(seed)
		if err != nil {
			return nil, err
		}
		rec := &messageRecord{Seed: hex.EncodeToString(raw), Accepted: []string{}, Refused: []string{}}
		for _, m := range mutants(seed.ProtoReflect()) {
			c := proto.Clone(seed)
			m.apply(c.ProtoReflect())
			if k.check(c) == nil {
				rec.Accepted = append(rec.Accepted, m.id)
			} else {
				rec.Refused = append(rec.Refused, m.id)
			}
		}
		sort.Strings(rec.Accepted)
		sort.Strings(rec.Refused)
		out[k.name] = rec
	}
	return out, nil
}

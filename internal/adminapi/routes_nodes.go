package adminapi

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Shared/wire"

	"github.com/Kup1ng/CtrlZ-Panel/internal/adminapi/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostfw"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtoken"
	"github.com/Kup1ng/CtrlZ-Panel/internal/nodeadmin"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The node routes of the admin half of enrolment, and the reads of the nodes page (p4-nodes 4.2 steps 1 to 5,
// 4.5, 9.2). Handlers decode, judge and call the store; every write is one transaction with its audit row.
// No route here writes policy_outbox (T-081): a pending node is in no PairTable, so a confirmation changes
// nothing the compiler reads.

const (
	// enrollmentTTL is the life of an enrolment token (R19, D31).
	enrollmentTTL = 15 * time.Minute
	// addressWait is the fixed wait before a given-up address may go back to the provider (SC 8a.4).
	addressWait = 30 * 24 * time.Hour
	// keptLimit is the bound of the worker's list of kept rows (adminjobs.maxKeptListed).
	keptLimit    = 500
	givenUpLimit = 100
)

func errAddress(field string) *httpx.Error {
	return httpx.New(http.StatusUnprocessableEntity, httpx.CodeAddressRefused).WithFields(httpx.FieldError{Name: field, Code: "refused"})
}

// errSource refuses the one address an enrolment is to be bound to; code says which rule refused it, so the page can say
// what to do (p4-nodes 4.2a item 2).
func errSource(code string) *httpx.Error {
	return httpx.New(http.StatusUnprocessableEntity, httpx.CodeAddressRefused).WithFields(httpx.FieldError{Name: "bound_ip", Code: code})
}

// parseSource reads that address. It is required: the firewall opens 9443 to it and to nothing else, so an enrolment
// without one could never be used (owner decision 9). Usable is the firewall file's own rule, so an address accepted here
// is one the sets hold.
func parseSource(text *string) (netip.Addr, *httpx.Error) {
	if text == nil {
		return netip.Addr{}, errValidation("bound_ip", "required")
	}
	a, err := nodeadmin.ParseAddr(*text)
	if err != nil || !hostfw.Usable(a) {
		return netip.Addr{}, errSource("refused")
	}
	return a, nil
}

// judgeSource asks the two questions about a readable address that need the fleet and the deployment. A proxy address
// is left out of every set, so it would be bound to an address that is never let in. A node that could not reach the hub
// from it, because the hub host is an address of the other family, is told at the form. A private address is taken
// also behind a public hub address (nodeadmin.Installer.SourceProblem).
func (s *Server) judgeSource(bound netip.Addr, proxies []netip.Addr, seen bool) *httpx.Error {
	for _, p := range proxies {
		if p.IsValid() && p.Unmap() == bound.Unmap() {
			return errSource("proxy_address")
		}
	}
	// An address the hub itself saw this token come from has arrived once already.
	if seen || s.d.Install == nil {
		return nil
	}
	if code := s.d.Install.SourceProblem(bound); code != "" {
		return errSource(code)
	}
	return nil
}

// addressesClaimed refuses an advertised dns or free address that a claim of any tenant holds (P3 4.6, Node and panel addresses). The
// trigger nodes_address_claimed is the guarantee, under the claim locks; this is the same question asked first, so the answer is a name
// and says nothing of whose claim it is. Only an address the write changes is asked, so a node whose address already sits in a claim can
// still be edited elsewhere (the press and the range add no longer make that state).
func addressesClaimed(g store.GlobalTx, changed ...netip.Addr) error {
	for _, a := range changed {
		if !a.IsValid() {
			continue
		}
		if held, err := g.NodeAddressClaimed(a); err != nil {
			return err
		} else if held {
			return httpx.New(http.StatusConflict, httpx.CodeAddressClaimed)
		}
	}
	return nil
}

// claimRace turns the trigger's refusal of a write the route had just judged free of claims into the route's own answer: a press or an
// admin range that commits between the question and the write must not turn a documented 409 into a generic failure.
func claimRace(err error) error {
	if errors.Is(err, store.ErrAddressClaimed) {
		return httpx.New(http.StatusConflict, httpx.CodeAddressClaimed)
	}
	return err
}

func errEnrollmentState() *httpx.Error {
	return httpx.New(http.StatusConflict, httpx.CodeEnrollmentState)
}

// addrText renders an optional address of a node row for the API.
func addrText(a *netip.Addr) *string {
	if a == nil || !a.IsValid() {
		return nil
	}
	s := nodeadmin.AddrText(*a)
	return &s
}

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// parseAddrs judges the four addresses of a new node. The bind addresses may be private (1:1 NAT); the
// advertised ones are public outside a lab build (4.2 steps 1 and 4).
func parseAddrs(b gen.CreateNodeEnrollmentRequest) (nodeadmin.EnrollAddrs, *httpx.Error) {
	var out nodeadmin.EnrollAddrs
	parseOne := func(field, text string, check func(netip.Addr) error) (netip.Addr, *httpx.Error) {
		a, err := nodeadmin.ParseAddr(text)
		if err != nil || check(a) != nil {
			return netip.Addr{}, errAddress(field)
		}
		return a, nil
	}
	var e *httpx.Error
	if out.DNSBind, e = parseOne("dns_bind_ip", b.DnsBindIp, nodeadmin.CheckBind); e != nil {
		return out, e
	}
	if out.DNSAdv, e = parseOne("dns_advertised_ip", b.DnsAdvertisedIp, nodeadmin.CheckAdvertised); e != nil {
		return out, e
	}
	if out.ProxyBind, e = parseOne("proxy_bind_ip", b.ProxyBindIp, nodeadmin.CheckBind); e != nil {
		return out, e
	}
	if out.ProxyAdv, e = parseOne("proxy_advertised_ip", b.ProxyAdvertisedIp, nodeadmin.CheckAdvertised); e != nil {
		return out, e
	}
	// The FREE_IP pair (SC 5.2b): both or neither, and different from the node's own other addresses.
	if (b.FreeBindIp == nil) != (b.FreeAdvertisedIp == nil) {
		return out, errAddress("free_bind_ip")
	}
	if b.FreeBindIp != nil {
		if out.FreeBind, e = parseOne("free_bind_ip", *b.FreeBindIp, nodeadmin.CheckBind); e != nil {
			return out, e
		}
		if out.FreeAdv, e = parseOne("free_advertised_ip", *b.FreeAdvertisedIp, nodeadmin.CheckAdvertised); e != nil {
			return out, e
		}
		if nodeadmin.CheckFreePair(out.FreeBind, out.FreeAdv, out.DNSBind, out.DNSAdv, out.ProxyBind, out.ProxyAdv) != nil {
			return out, errAddress("free_advertised_ip")
		}
	}
	return out, nil
}

// CreateNodeEnrollment is POST /node-enrollments (4.2 step 1). The install command is built before the row is
// made: a panel with no pin file, root or signed bundle cannot show a command, and a token nobody can use
// would only expire.
func (s *Server) CreateNodeEnrollment(ctx context.Context, req gen.CreateNodeEnrollmentRequestObject) (gen.CreateNodeEnrollmentResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	addrs, herr := parseAddrs(*req.Body)
	if herr != nil {
		return nil, herr
	}
	bound, herr := parseSource(req.Body.BoundIp)
	if herr != nil {
		return nil, herr
	}
	if s.d.Install == nil {
		return nil, httpx.Unavailable()
	}
	token, hash, err := hubtoken.New(nil)
	if err != nil {
		return nil, err
	}
	// The fleet is read first and a failed read fails the request: a command without the list would let the new node's host use another
	// node as its resolver (p6-ops 9.6, T-561), and the admin could not tell.
	var proxies []netip.Addr
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		var err error
		if addrs.Fleet, err = g.NodeFleetDNSIPs(); err != nil {
			return err
		}
		proxies, err = g.NodeProxyAddresses()
		return err
	})
	if err != nil {
		return nil, err
	}
	// The new node's own proxy pair counts as "any node".
	if herr := s.judgeSource(bound, append(proxies, addrs.ProxyBind, addrs.ProxyAdv), false); herr != nil {
		return nil, herr
	}
	command, err := s.d.Install.Command(token, addrs, s.now())
	if err != nil {
		// No node bundle above the floor is the one case with an answer of its own (p6-ops 6.2 item 10): the admin imports one. Which other
		// file was missing is the operator's to find in the deployment; the answer says only that the command cannot be made yet.
		if errors.Is(err, nodeadmin.ErrNoNodeBundle) {
			return nil, errConflict(httpx.CodeNoNodeBundle)
		}
		return nil, httpx.Unavailable()
	}
	var id uuid.UUID
	var expires time.Time
	err = s.global(ctx, func(g store.GlobalTx) error {
		var err error
		if id, expires, err = g.NodeEnrollmentCreate(hash, enrollmentTTL, bound); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeEnrollmentCreate{Enrollment: id, BoundIP: auditAddr(&bound)})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.CreateNodeEnrollment201JSONResponse{Id: id, ExpiresAt: expires.UTC(), InstallCommand: command}, nil
}

// SetNodeEnrollmentSource is POST /node-enrollments/{id}:source (4.2a item 5): the admin corrects the one address of an
// issued enrolment. The token and its expiry stay, so the command already copied to the host is run again.
func (s *Server) SetNodeEnrollmentSource(ctx context.Context, req gen.SetNodeEnrollmentSourceRequestObject) (gen.SetNodeEnrollmentSourceResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	bound, herr := parseSource(req.Body.BoundIp)
	if herr != nil {
		return nil, herr
	}
	err = s.global(ctx, func(g store.GlobalTx) error {
		rec, _, found, err := g.NodeEnrollmentLock(req.Id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if rec.State != "issued" {
			return errEnrollmentState()
		}
		proxies, err := g.NodeProxyAddresses()
		if err != nil {
			return err
		}
		seen := rec.RefusedFrom != nil && rec.RefusedFrom.Unmap() == bound.Unmap()
		if herr := s.judgeSource(bound, proxies, seen); herr != nil {
			return herr
		}
		// The statement holds the expiry: an expired record is still 'issued' until the worker moves it.
		ok, err := g.NodeEnrollmentSource(req.Id, bound)
		if err != nil {
			return err
		}
		if !ok {
			return errEnrollmentState()
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeEnrollmentSource{Enrollment: req.Id, OldIP: auditAddr(rec.BoundIP), NewIP: auditAddr(&bound)})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.SetNodeEnrollmentSource204Response{}, nil
}

func enrollmentRow(e store.NodeEnrollment) gen.NodeEnrollmentRow {
	row := gen.NodeEnrollmentRow{
		Id: e.ID, State: gen.NodeEnrollmentRowState(e.State), CreatedAt: e.CreatedAt.UTC(), ExpiresAt: e.ExpiresAt.UTC(),
		BoundIp: addrText(e.BoundIP), NodeId: e.NodeID, KeyFingerprint: nonEmpty(e.Fingerprint),
		DnsBindIp: addrText(e.DNSBind), DnsAdvertisedIp: addrText(e.DNSAdv), ProxyBindIp: addrText(e.ProxyBind), ProxyAdvertisedIp: addrText(e.ProxyAdv),
		FreeBindIp: addrText(e.FreeBind), FreeAdvertisedIp: addrText(e.FreeAdv),
		Hostname: nonEmpty(e.Hostname), OsRelease: nonEmpty(e.OSRelease), NodeVersion: nonEmpty(e.NodeVersion),
		EnrolledAt: timePtr(e.EnrolledAt), EnrolledFrom: addrText(e.EnrolledFrom), ApprovedAt: timePtr(e.ApprovedAt), RejectedAt: timePtr(e.RejectedAt),
	}
	// A refused source is something to act on only while the token can still be used and the address is not already the
	// bound one.
	if e.State == "issued" && e.RefusedFrom != nil && (e.BoundIP == nil || e.RefusedFrom.Unmap() != e.BoundIP.Unmap()) {
		row.RefusedFrom, row.RefusedAt = addrText(e.RefusedFrom), timePtr(e.RefusedAt)
	}
	return row
}

// ListNodeEnrollments is GET /node-enrollments.
func (s *Server) ListNodeEnrollments(ctx context.Context, req gen.ListNodeEnrollmentsRequestObject) (gen.ListNodeEnrollmentsResponseObject, error) {
	before, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.NodeEnrollmentPage{Items: []gen.NodeEnrollmentRow{}}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.NodeEnrollmentsPage(before, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		for _, r := range rows {
			out.Items = append(out.Items, enrollmentRow(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListNodeEnrollments200JSONResponse(out), nil
}

// normalizeFingerprint folds what a person types from a console into the 64 lower-case hex digits the record
// holds: case, and the spaces, colons and hyphens a fingerprint is often grouped with.
func normalizeFingerprint(s string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(s) {
		if c == ' ' || c == ':' || c == '-' {
			continue
		}
		b.WriteRune(c)
	}
	return b.String()
}

// firstFreeSlot is the lowest slot of 1 to 4 that no node holds, or 0 when none is free (D25).
func firstFreeSlot(taken []int) int {
	for slot := 1; slot <= 4; slot++ {
		used := false
		for _, t := range taken {
			if t == slot {
				used = true
			}
		}
		if !used {
			return slot
		}
	}
	return 0
}

// ConfirmNodeEnrollment is POST /node-enrollments/{id}:confirm (4.2 step 4). All of it is one transaction under
// the lock of the record, so the node row, the approval and the audit row commit together or not at all.
func (s *Server) ConfirmNodeEnrollment(ctx context.Context, req gen.ConfirmNodeEnrollmentRequestObject) (gen.ConfirmNodeEnrollmentResponseObject, error) {
	if req.Body == nil {
		return nil, httpx.BadRequest()
	}
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	name := strings.TrimSpace(req.Body.Name)
	if n := utf8.RuneCountInString(name); n < 1 || n > 64 {
		return nil, errValidation("name", "invalid")
	}
	typed := normalizeFingerprint(req.Body.Fingerprint)
	var nodeID uuid.UUID
	var slot int
	err = s.global(ctx, func(g store.GlobalTx) error {
		// The table check below reads the membership and then writes a row that joins it, so two confirmations or an
		// approval at the same moment must not both pass on rows the other is about to change.
		if err := g.NodePairsLock(); err != nil {
			return err
		}
		// The deferred trigger node_upstreams_no_loop also judges the row this route inserts, so the rule is asked
		// here, under the same lock as the address edit, to answer by name and not as a bare constraint error.
		if err := g.NodeUpstreamsLock(); err != nil {
			return err
		}
		rec, spki, found, err := g.NodeEnrollmentLock(req.Id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if rec.State != "pending_approval" || len(spki) == 0 {
			return errEnrollmentState()
		}
		if typed != rec.Fingerprint {
			return httpx.New(http.StatusUnprocessableEntity, httpx.CodeFingerprintMismatch)
		}
		// A node from before D82 ignores free_bind_ip and keeps the free path on DNS_IP, where a claim can identify a free user, and it refuses
		// every NodeConfig of this hub (SC 5.2b, Mixed versions): it is upgraded before it is confirmed. The version is what the host said at
		// Enroll; a missing or unparsable one counts as below.
		if !wire.NodeVersionAtLeast(rec.NodeVersion, wire.MinFreeIPNodeVersion) {
			return httpx.New(http.StatusConflict, httpx.CodeNodeOutdated)
		}
		known, err := g.NodeKeyKnown(spki)
		if err != nil {
			return err
		}
		if known {
			return httpx.New(http.StatusConflict, httpx.CodeNodeKeyReused)
		}
		// The record's addresses were written by the node. The same rules as the request of step 1 apply
		// again, because a record is what the host said, not what the admin chose.
		if rec.DNSBind == nil || rec.DNSAdv == nil {
			return errAddress("dns_bind_ip")
		}
		if nodeadmin.CheckBind(*rec.DNSBind) != nil {
			return errAddress("dns_bind_ip")
		}
		if nodeadmin.CheckAdvertised(*rec.DNSAdv) != nil {
			return errAddress("dns_advertised_ip")
		}
		if rec.ProxyBind != nil && nodeadmin.CheckBind(*rec.ProxyBind) != nil {
			return errAddress("proxy_bind_ip")
		}
		if rec.ProxyAdv != nil && nodeadmin.CheckAdvertised(*rec.ProxyAdv) != nil {
			return errAddress("proxy_advertised_ip")
		}
		var freeBind, freeAdv netip.Addr
		if rec.FreeBind != nil && rec.FreeAdv != nil {
			freeBind, freeAdv = *rec.FreeBind, *rec.FreeAdv
		}
		var proxyBind, proxyAdv netip.Addr
		if rec.ProxyBind != nil {
			proxyBind = *rec.ProxyBind
		}
		if rec.ProxyAdv != nil {
			proxyAdv = *rec.ProxyAdv
		}
		if (rec.FreeBind == nil) != (rec.FreeAdv == nil) {
			return errAddress("free_bind_ip")
		}
		if nodeadmin.CheckFreePair(freeBind, freeAdv, *rec.DNSBind, *rec.DNSAdv, proxyBind, proxyAdv) != nil {
			return errAddress("free_advertised_ip")
		}
		// An address that has had another role is never given to this one (SC 5.2b, No role change); asked here so the answer is a name.
		for _, c := range []struct {
			role string
			addr netip.Addr
		}{{"dns", *rec.DNSAdv}, {"proxy", proxyAdv}, {"free", freeAdv}} {
			if !c.addr.IsValid() {
				continue
			}
			if taken, err := g.NodeAddressRoleTaken(uuid.Nil, c.role, c.addr); err != nil {
				return err
			} else if taken {
				return httpx.New(http.StatusConflict, httpx.CodeAddressReused)
			}
		}
		// A node never takes an address a tenant's claim holds (P3 4.6, Node and panel addresses); the trigger nodes_address_claimed judges the row
		// this route inserts, so the answer is asked here and is a name.
		if err := addressesClaimed(g, *rec.DNSAdv, freeAdv); err != nil {
			return err
		}
		// The trigger node_upstreams_no_loop covers the free pair too, so the answer is asked for it here and is a name.
		for _, a := range []netip.Addr{*rec.DNSAdv, *rec.DNSBind, freeBind, freeAdv} {
			if !a.IsValid() {
				continue
			}
			if loops, err := g.UpstreamLoops(a); err != nil {
				return err
			} else if loops {
				return httpx.New(http.StatusConflict, httpx.CodeUpstreamLoop)
			}
		}
		taken, err := g.NodeSlotsTaken()
		if err != nil {
			return err
		}
		if slot = firstFreeSlot(taken); slot == 0 {
			return httpx.New(http.StatusConflict, httpx.CodeNodeLimitReached)
		}
		nn := store.NewNode{Slot: slot, Name: name, DNSBind: *rec.DNSBind, DNSAdv: *rec.DNSAdv, SPKI: spki, FreeBind: freeBind, FreeAdv: freeAdv}
		if rec.ProxyBind != nil {
			nn.ProxyBind = *rec.ProxyBind
		}
		if rec.ProxyAdv != nil {
			nn.ProxyAdv = *rec.ProxyAdv
		}
		// The address the host enrolled from is kept when it is a private path to the panel or the address the admin wrote
		// (hostfw.PanelSource, p6-ops 9.5), so it can be a public one: the host firewall then opens the hub and chrony to it as
		// well as to the DNS address, for as long as the node lives. The new node's own proxy pair counts as "any node".
		if rec.EnrolledFrom != nil {
			proxies, err := g.NodeProxyAddresses()
			if err != nil {
				return err
			}
			proxies = append(proxies, nn.ProxyBind, nn.ProxyAdv)
			// A proxy address is in no set of the firewall, so a node that dials from one is shut out once its
			// certificate is issued: it is refused here, where the admin still can change what the host does.
			for _, a := range proxies {
				if a.IsValid() && a.Unmap() == rec.EnrolledFrom.Unmap() {
					return errAddress("enrolled_from")
				}
			}
			var bound netip.Addr
			if rec.BoundIP != nil {
				bound = *rec.BoundIP
			}
			nn.PanelSource = hostfw.PanelSource(*rec.EnrolledFrom, nn.DNSAdv, bound, proxies)
		}
		if nodeID, err = g.NodeInsert(nn); err != nil {
			return claimRace(err)
		}
		// The table the log would carry once this node is approved must be one every node accepts (SC 8a.4,
		// Valid table): a node that repeats an address in use, or has no proxy address, is refused here and
		// not at the approval. The inserted row is read back in the same transaction.
		nodes, pairs, global, err := g.NodeMembership()
		if err != nil {
			return err
		}
		if terr := nodeadmin.CheckMembership(&nodeadmin.Membership{Nodes: nodes, Pairs: pairs, Global: global}, nodeID); terr != nil {
			return tableInvalid(terr)
		}
		if err := g.NodeEnrollmentApprove(req.Id, nodeID, p.AdminID); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeEnrollmentConfirm{Enrollment: req.Id, Node: nodeID, Slot: slot, PanelSource: nn.PanelSource.IsValid()})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.ConfirmNodeEnrollment201JSONResponse{NodeId: nodeID, Slot: slot}, nil
}

// tableInvalid is the answer for a PairTable the shared validators refuse. The reason is the validator's
// stable phrase (a field and a rule, never a value) folded into the alphabet of an error code.
func tableInvalid(err error) *httpx.Error {
	reason := "invalid"
	if te, ok := err.(*nodeadmin.TableError); ok {
		reason = te.Reason
	}
	var b strings.Builder
	for _, c := range strings.ToLower(reason) {
		switch {
		case c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '_', c == '.', c == '-':
			b.WriteRune(c)
		default:
			b.WriteByte('_')
		}
	}
	code := b.String()
	if code == "" || code[0] < 'a' || code[0] > 'z' {
		code = "t" + code
	}
	if len(code) > 64 {
		code = code[:64]
	}
	return httpx.New(http.StatusUnprocessableEntity, httpx.CodeTableInvalid).WithFields(httpx.FieldError{Name: "pair_table", Code: code})
}

// RejectNodeEnrollment is POST /node-enrollments/{id}:reject.
func (s *Server) RejectNodeEnrollment(ctx context.Context, req gen.RejectNodeEnrollmentRequestObject) (gen.RejectNodeEnrollmentResponseObject, error) {
	p, err := principal(ctx)
	if err != nil {
		return nil, err
	}
	err = s.global(ctx, func(g store.GlobalTx) error {
		rec, _, found, err := g.NodeEnrollmentLock(req.Id)
		if err != nil {
			return err
		}
		if !found {
			return httpx.NotFound()
		}
		if rec.State != "issued" && rec.State != "pending_approval" {
			return errEnrollmentState()
		}
		if err := g.NodeEnrollmentReject(req.Id); err != nil {
			return err
		}
		_, err = audit.Admin(g, s.now(), p.AdminID, httpx.ClientIPFrom(g.Context()), audit.NodeEnrollmentReject{Enrollment: req.Id})
		return err
	})
	if err != nil {
		return nil, err
	}
	return gen.RejectNodeEnrollment204Response{}, nil
}

// maxSafeInt is 2^53-1, the largest count a JSON number holds for every reader of the document (the schema's maximum).
const maxSafeInt = 1<<53 - 1

// versionInfo reads the fields of the hub's Heartbeat summary that the page shows. The hub writes the JSON
// (p4-nodes 3.2 item 8); a field of another type than the one expected is left out, so a change on the hub's
// side shows as a missing value and never as an error of the page.
type versionInfo struct {
	nodeVersion, unboundVersion, catalogVersion string
	blobMajorMax, quarantined, qps, cacheHit    *int
	// spoolBytes and spoolDroppedRows are the node's log spool (P5 4.4, 8.9). They are int64 because they count bytes and rows, up to 2^53.
	spoolBytes, spoolDroppedRows *int64
	isolated                     *bool
}

func parseVersionInfo(raw []byte) versionInfo {
	var m map[string]json.RawMessage
	var v versionInfo
	if json.Unmarshal(raw, &m) != nil {
		return v
	}
	str := func(key string, max int) string {
		var s string
		if json.Unmarshal(m[key], &s) == nil && len(s) <= max && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f }) {
			return s
		}
		var n json.Number
		if json.Unmarshal(m[key], &n) == nil && len(n) <= max {
			return n.String()
		}
		return ""
	}
	num := func(key string, lo, hi int) *int {
		var n int
		if json.Unmarshal(m[key], &n) == nil && n >= lo && n <= hi {
			return &n
		}
		return nil
	}
	v.nodeVersion, v.unboundVersion, v.catalogVersion = str("node_version", 64), str("unbound_version", 64), str("catalog_version", 64)
	v.blobMajorMax = num("blob_major_max", 0, 65535)
	v.quarantined = num("quarantined", 0, 1<<31-1)
	v.qps = num("qps", 0, 1<<31-1)
	v.cacheHit = num("cache_hit_permille", 0, 1000)
	big := func(key string) *int64 {
		var n int64
		if json.Unmarshal(m[key], &n) == nil && n >= 0 && n <= maxSafeInt {
			return &n
		}
		return nil
	}
	v.spoolBytes, v.spoolDroppedRows = big("spool_bytes"), big("spool_dropped_rows")
	var b bool
	if json.Unmarshal(m["isolated"], &b) == nil {
		v.isolated = &b
	}
	return v
}

func nodeView(n store.NodeRow) gen.NodeView {
	vi := parseVersionInfo(n.VersionInfo)
	lag := n.ConfigHead - n.AppliedSeq
	if lag < 0 {
		lag = 0
	}
	v := gen.NodeView{
		Id: n.ID, Slot: n.Slot, Name: n.Name, Status: gen.NodeViewStatus(n.Status), ResolveMode: gen.NodeViewResolveMode(n.ResolveMode),
		ProxyBlocked: n.ProxyBlocked, DnsBindIp: addrText(n.DNSBind), DnsAdvertisedIp: addrText(n.DNSAdv),
		ProxyBindIp: addrText(n.ProxyBind), ProxyAdvertisedIp: addrText(n.ProxyAdv), KeyFingerprint: nonEmpty(n.SPKIHex),
		FreeBindIp: addrText(n.FreeBind), FreeAdvertisedIp: addrText(n.FreeAdv), RoleHeld: n.RoleHeld, PanelSourceIp: addrText(n.PanelSource),
		CreatedAt: n.CreatedAt.UTC(), LastHeartbeatAt: timePtr(n.LastHeartbeatAt),
		NodeVersion: nonEmpty(vi.nodeVersion), UnboundVersion: nonEmpty(vi.unboundVersion), CatalogVersion: nonEmpty(vi.catalogVersion),
		BlobMajorMax: vi.blobMajorMax, Isolated: vi.isolated, Quarantined: vi.quarantined, Qps: vi.qps, CacheHitPermille: vi.cacheHit,
		SpoolBytes: vi.spoolBytes, SpoolDroppedRows: vi.spoolDroppedRows,
		AppliedSeq: n.AppliedSeq, ConfigHead: n.ConfigHead, AppliedSeqLag: lag,
		DnsWithdrawn: n.DNSWithdrawn, DnsHold: n.DNSHold, DnsLastFailbackAt: timePtr(n.DNSLastFailback), DnsFlapUntil: timePtr(n.DNSFlapUntil),
		PairPeerId: n.PairPeer, PendingRequests: n.PendingRequests,
	}
	hubState(&v, n)
	xi := parseXrayInfo(n.VersionInfo)
	v.XrayVersion, v.ProxyListening, v.ProxyOpenConnections = nonEmpty(xi.version), xi.proxyListening, xi.proxyOpen
	v.ProxyUnreachable = ptr(n.ProxyUnreachable)
	v.BindError = bindErrorOf(n.VersionInfo)
	return v
}

// hubState adds what the hub wrote of the node's return and drain. A node the hub has written no row for gets none of the four fields,
// which the page reads as "not reported yet"; one it has written gets all of the list and the state, so an empty list is a
// statement that every condition is met.
func hubState(v *gen.NodeView, n store.NodeRow) {
	if n.DrainState == nil {
		return
	}
	unmet := append(make([]string, 0, len(n.F3Unmet)), n.F3Unmet...)
	state := *n.DrainState
	v.F3Unmet, v.F3DueAt, v.DrainState, v.DrainSince = &unmet, timePtr(n.F3DueAt), &state, timePtr(n.DrainSince)
}

// ListNodes is GET /nodes.
func (s *Server) ListNodes(ctx context.Context, req gen.ListNodesRequestObject) (gen.ListNodesResponseObject, error) {
	after, err := uuidCursor(req.Params.Cursor)
	if err != nil {
		return nil, err
	}
	limit := pageLimit(req.Params.Limit)
	out := gen.NodePage{Items: []gen.NodeView{}}
	err = s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.NodesPage(after, limit+1)
		if err != nil {
			return err
		}
		if len(rows) > limit {
			rows = rows[:limit]
			out.NextCursor = ptr(encodeKey(rows[len(rows)-1].ID.String()))
		}
		for _, r := range rows {
			out.Items = append(out.Items, nodeView(r))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.ListNodes200JSONResponse(out), nil
}

// GetNode is GET /nodes/{id}.
func (s *Server) GetNode(ctx context.Context, req gen.GetNodeRequestObject) (gen.GetNodeResponseObject, error) {
	var v gen.NodeView
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		n, ok, err := g.NodeGet(req.Id)
		if err != nil {
			return err
		}
		if !ok {
			return httpx.NotFound()
		}
		v = nodeView(n)
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetNode200JSONResponse(v), nil
}

// The audit actions whose params record the addresses a node gave up (SC 8a.4, Addresses given up). The routes
// that remove a node and edit its advertised addresses write them with the params old_dns_ip, old_proxy_ip
// and name; the page reads them back here.
const (
	auditNodeRemove         = "node.remove"
	auditNodeAddressesEdit  = "node.addresses_change"
	givenUpScan             = 200
	givenUpParamDNS         = "old_dns_ip"
	givenUpParamProxy       = "old_proxy_ip"
	givenUpParamFree        = "old_free_ip"
	givenUpParamName        = "name"
	givenUpTargetNodePrefix = "node:"
)

// ListAddressesGivenUp is GET /nodes/addresses-given-up. The panel can neither see nor enforce what happens to
// an address after it is given up, so the list is a warning: each address, the node and the time, and the date
// from which giving it back to the provider is safe. An address a node row holds again is not given up.
func (s *Server) ListAddressesGivenUp(ctx context.Context, _ gen.ListAddressesGivenUpRequestObject) (gen.ListAddressesGivenUpResponseObject, error) {
	out := gen.AddressesGivenUp{Items: []gen.AddressGivenUp{}}
	now := s.now()
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		rows, err := g.AddressesGivenUpRows([]string{auditNodeRemove, auditNodeAddressesEdit}, givenUpScan)
		if err != nil {
			return err
		}
		held, err := g.NodeAddressesHeld()
		if err != nil {
			return err
		}
		isHeld := func(a netip.Addr) bool {
			for _, h := range held {
				if h == a {
					return true
				}
			}
			return false
		}
		// Rows come newest first, and an address counts from the newest row that gave it up: an earlier row of the
		// same address (an edit that kept it, or a node that took it back and gave it up again) would show a date
		// before the node stopped serving it plus the wait, and the list is the only guard against an early return.
		seen := map[netip.Addr]bool{}
		for _, r := range rows {
			safe := r.At.Add(addressWait)
			if !safe.After(now) {
				continue
			}
			var params map[string]any
			if json.Unmarshal(r.Params, &params) != nil {
				continue
			}
			var node *uuid.UUID
			if id, err := uuid.Parse(strings.TrimPrefix(r.Target, givenUpTargetNodePrefix)); err == nil && strings.HasPrefix(r.Target, givenUpTargetNodePrefix) {
				node = &id
			}
			var nodeName *string
			if nm, ok := params[givenUpParamName].(string); ok && nm != "" && nm != string(audit.NodeNameInvalid) && utf8.RuneCountInString(nm) <= 64 {
				nodeName = &nm
			}
			for _, k := range []struct {
				param string
				kind  gen.AddressGivenUpKind
			}{{givenUpParamDNS, "dns"}, {givenUpParamProxy, "proxy"}, {givenUpParamFree, "free"}} {
				text, _ := params[k.param].(string)
				a, err := nodeadmin.ParseAddr(text)
				if err != nil || isHeld(a) || seen[a] {
					continue
				}
				seen[a] = true
				out.Items = append(out.Items, gen.AddressGivenUp{
					Address: nodeadmin.AddrText(a), Kind: k.kind, NodeId: node, NodeName: nodeName,
					GivenUpAt: r.At.UTC(), SafeFrom: safe.UTC(),
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if len(out.Items) > givenUpLimit {
		out.Items = out.Items[:givenUpLimit]
	}
	return gen.ListAddressesGivenUp200JSONResponse(out), nil
}

// GetNodeReports is GET /nodes/{id}/reports (4.5): after a suspected compromise the admin reads what the node
// reported that other people relied on. Since D82 no claim is taken on a node's observation (the nodes send no ProofObservation),
// so `claims` is always empty and the report lists the learned rows the node_revoked job could not delete; `from` and `to` are
// accepted and no longer bound anything. The report outlives the node row (the ids of the trace carry no foreign key), so a removed
// node answers too.
func (s *Server) GetNodeReports(ctx context.Context, req gen.GetNodeReportsRequestObject) (gen.GetNodeReportsResponseObject, error) {
	out := gen.NodeReports{Claims: []gen.TakenClaim{}, KeptRows: []gen.KeptRow{}}
	err := s.readGlobal(ctx, func(g store.GlobalTx) error {
		progress, err := g.NodeRevokedProgress(req.Id)
		if err != nil {
			return err
		}
		out.KeptRows, out.KeptTruncated = keptRows(progress, req.Id)
		if len(progress) > 0 {
			return nil
		}
		// Nothing to show: an id that never was is not_found, a node whose row was removed is an empty report.
		known, err := g.NodeExists(req.Id)
		if err != nil {
			return err
		}
		if !known {
			if known, err = g.NodeRemovedAudited(req.Id); err != nil {
				return err
			}
		}
		if !known {
			return httpx.NotFound()
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return gen.GetNodeReports200JSONResponse(out), nil
}

// keptRows reads the rows the node_revoked job left in place from its progress documents (8, Revoked node):
// `{"kept": [{"tenant_id": ..., "endpoint_id": ..., "node_id": ...}], "kept_total": n}`. A job covers every node it
// superseded, so an entry that names another node is not this node's report; an entry that names none is kept. A
// document of another shape adds nothing, and a row seen in two jobs is listed once. truncated is true when the
// worker's list was shorter than its exact kept_total, or the list here reached its bound.
func keptRows(docs []json.RawMessage, node uuid.UUID) (rows []gen.KeptRow, truncated bool) {
	rows = []gen.KeptRow{}
	seen := map[gen.KeptRow]bool{}
	for _, d := range docs {
		var p struct {
			Kept []struct {
				TenantID   uuid.UUID `json:"tenant_id"`
				EndpointID uuid.UUID `json:"endpoint_id"`
				NodeID     uuid.UUID `json:"node_id"`
			} `json:"kept"`
			KeptTotal int `json:"kept_total"`
		}
		if json.Unmarshal(d, &p) != nil {
			continue
		}
		if p.KeptTotal > len(p.Kept) {
			truncated = true
		}
		for _, k := range p.Kept {
			if k.NodeID != uuid.Nil && k.NodeID != node {
				continue
			}
			row := gen.KeptRow{TenantId: k.TenantID, EndpointId: k.EndpointID}
			if k.TenantID == uuid.Nil || k.EndpointID == uuid.Nil || seen[row] {
				continue
			}
			if len(rows) >= keptLimit {
				truncated = true
				continue
			}
			seen[row] = true
			rows = append(rows, row)
		}
	}
	return rows, truncated
}

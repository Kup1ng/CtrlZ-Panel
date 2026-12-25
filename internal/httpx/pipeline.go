package httpx

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/go-chi/chi/v5"

	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/budget"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Resolved is what a Resolver found for a request.
type Resolved struct {
	// Ctx carries the principal for the handler.
	Ctx context.Context
	// Live says the cookie belonged to a live session, whether or not a gate then
	// refused the request. A live session gets its session-lookup token back
	// (spec 2.3 step 9); only cookies that resolve to nothing stay charged.
	Live bool
	// Dead says the cookie names a session that is gone for good: no row, a revoked or an ended
	// one. The pipeline remembers its lookup key and refuses the cookie from then on without a
	// lookup (deadSet, primitives-r6-5). A lookup that failed (the database is down) is not dead.
	Dead bool
	// SessionID is the id of the live session the cookie belongs to. It does not change when
	// the cookie is rotated (reauth, refresh, a new factor), so it is the key of the route's
	// session class that a client cannot reset by asking for a new cookie (tenant-r6-5). Empty
	// for a cookie that is not a live session.
	SessionID string
	// Tenant is the tenant id of a live session, for the budgets that count a whole tenant (bulk-write-tenant) and for the
	// place of a heavy request (spec 6.5). Empty for a cookie that is not a live session.
	Tenant string
}

// Resolver turns a cookie into a principal for one service (spec 2.3 step 9):
// the tenant API reads sessions, the admin API admin_sessions. It applies the
// gates of 3.5 or 10.3 and returns the *Error for a refusal.
type Resolver interface {
	// CookieName is the cookie the service reads.
	CookieName() string
	// Screen says, without any I/O, whether the cookie can have been issued by
	// this service, and returns the key its lookup is charged to. A cookie that
	// cannot have been (wrong shape, wrong tag) is answered 401 session_expired
	// and charged to nothing, so junk never spends a budget that live sessions
	// share (round 4, tenant-r4-4). tokenSession is the id of the session the cookie opens, read from the body its
	// tag covers, or empty when the service keeps no tag (a unit test): the miss budget is keyed on it, and on
	// nothing wider (a budget keyed on the account let one stolen session's dead cookies refuse every live
	// session of the owner, round 8, tenant-r8-3).
	Screen(cookie string) (lookupKey, tokenSession string, ok bool)
	Resolve(ctx context.Context, cookie string, op apispec.Operation) (Resolved, error)
}

// TokenReader is the API token path of a service (P3 6.3): an operation whose x-ctrlz-token is read or write also accepts
// `Authorization: Bearer <token>` in place of the session cookie.
type TokenReader interface {
	// Screen says, with no I/O, whether the credential (the text after "Bearer ") can have been issued as an API token by this
	// service and has not expired, and returns the id of the row it names. A credential that cannot is answered 401 token_invalid
	// and charged to nothing, so junk never spends a budget that live tokens share.
	Screen(credential string) (id string, ok bool)
	// Resolve looks the token up and applies the gates that belong to the token: its tenant's status, the client address against
	// its allowed list, and its kind against the operation. client is the address the pipeline found, never a header. The *Error
	// it returns is the refusal.
	Resolve(ctx context.Context, credential string, op apispec.Operation, client netip.Addr) (Resolved, error)
}

// StepUpHeader carries the single-use token of an operation that asks for a proof every time (p1-auth 3.5a). It is a credential: no log,
// audit row or error may carry it.
const StepUpHeader = "X-Ctrlz-Step-Up"

// StepUpSpender spends the step-up token of the caller's own session, read from ctx (the principal the resolver set), for the target
// "METHOD /path". It reports whether one was spent. The service wires it with the store's one conditional UPDATE, so no handler can
// forget the spend and a token serves one request.
type StepUpSpender interface {
	Spend(ctx context.Context, target, token string) (bool, error)
}

// Pipeline is the request pipeline of spec 2.3 for one service. The same type
// serves the tenant and the admin API; only the resolver, the class table and
// the document differ.
type Pipeline struct {
	Log    *slog.Logger
	Strict bool // a request without X-Forwarded-For is refused (every environment but test)
	// PlainHTTPOrigin is a development run over plain http: an Origin whose scheme is http is then accepted when its
	// host is the service's own. The zero value judges the scheme, so a service that forgets to set it is the
	// strict one (tenant-r18-18: the first form took the scheme from Strict, which is on in dev as well).
	PlainHTTPOrigin bool
	// ClaimHost is the host of the claim link (D82, P3 7.5), or nil when the service has none. The one operation POST /public/claim-link
	// is judged by ClaimGate and not by the host check and the CSRF layers; every other operation still refuses this host.
	ClaimHost HostSource
	// TrustedProxies are the peers allowed to set X-Forwarded-For. With Strict and
	// a non-empty list, a request from any other peer is refused before the header
	// is read.
	TrustedProxies []netip.Prefix
	Host           HostSource
	Limiter        *ratelimit.Limiter
	Service        ratelimit.Service
	Ops            []apispec.Operation
	Resolver       Resolver
	// BaseURL is the server URL of the document, "/api/v1".
	BaseURL string
	// Proof returns the id of a proof the request carries that can be checked
	// without I/O (a device marker whose seal checks), and false for none. A class
	// with ProofAlt is charged to that id instead of the network, so a request that
	// carries a proof neither spends nor is refused by a bucket that strangers on
	// its network share (rule budget-keying). Nil means no class takes a proof.
	Proof func(*http.Request) (id, subject string, ok bool)
	// TokenProof is Proof for the bearer values a person holds between two steps of a sign-in (a ticket, an OTP challenge id,
	// a refresh token): it reads the one the operation carries, checks its tag with no I/O, and returns the id and the
	// subject a ProofAlt class charges instead of the network (D64 nat-proof-tag; internal/auth/proofmac). It runs before
	// the class is charged, so a body it needs is read here through PeekBody, within the limit the operation sets, and left for
	// the schema check. A value that does not check is no proof and the request is charged to the network like any other.
	// It is asked before Proof; the Held classes never ask it, since a bearer value is no device marker.
	TokenProof func(r *http.Request, op apispec.Operation) (id, subject string, ok bool)
	// Bearer reads the share or download link value of an operation of a ByLink class, screens it with no I/O (internal/auth/bearer)
	// and returns the id of the row it names. A value that does not screen (junk, a wrong tag, past its expiry) is answered 404
	// at once and charges nothing; one that does is charged to the class on that id, and no network bucket is charged
	// (P3 7.1). Build refuses a document with such an operation when it is nil.
	Bearer func(r *http.Request, op apispec.Operation) (key string, ok bool)
	// Tokens is the API token path (P3 6.3). Nil means the service takes no token: a bearer on any of its operations is then
	// 403 token_not_allowed, as it is on an operation whose x-ctrlz-token is none.
	Tokens TokenReader
	// Doc is the OpenAPI document the Ops were read from. Every request is checked
	// against its operation's schemas before any handler runs (Validator, rule
	// boundary-input), so the document and the check are the same bytes.
	Doc []byte
	// SkipRequestCheck is for the tests of the pipeline itself, whose operations are
	// stubs with no schemas. internal/lint fails for any non-test file that names it,
	// so a service cannot start without the check.
	SkipRequestCheck bool
	// DeadCapacity is how many dead cookies the pipeline remembers (0 is the default, deadCapacity). It is a field
	// so that the test of what a holder of more dead cookies than that can cost does not need sixty-five
	// thousand requests to fill the set.
	DeadCapacity int
	// Admission is the admission point of the heavy operations (spec 6.5): one place for each tenant, a spool file and one
	// first-in-first-out work pool. The api makes one and gives it here. Build refuses a document that has a heavy
	// operation when it is nil, so a route cannot go live without it.
	Admission *admission.Admission
	// StepUps spends the token of an operation marked x-ctrlz-step-up (p1-auth 3.5a). Build refuses a document with such an operation
	// when it is nil, so a marked route cannot go live without its proof being asked for.
	StepUps StepUpSpender
}

// BulkThreshold is the body limit above which an operation can be heavy: the import, upload and batch routes and the rule
// create have a limit above it (spec 6.5).
const BulkThreshold = 64 << 10

// ruleCreateID is the one operation that is heavy only by the size of its body: a rule create of at most DefaultBodyLimit
// bytes is an ordinary operation and keeps the default limit of AUTH 2.3 step 4.
const ruleCreateID = "createRules"

// heavy says whether the request takes the path of 6.5: every operation of the bulk-write class, and a rule create whose
// declared length is above the default limit or not declared.
func heavy(op apispec.Operation, r *http.Request) bool {
	// The CSV export of the Activity Log is heavy by its pool and not by its class (p5-analytics 8.2, 8.4): its rate is the
	// analytics one and its day budget is the tenant's analytics-export, so it takes the place, the queue and the spool and
	// none of the bulk-write charges.
	if op.Rate == ratelimit.BulkWrite || op.Pool == apispec.PoolPlace {
		return true
	}
	if isRawBody(op) {
		// A raw chunk is at most 1 MiB, is never spooled or held, and has no tenant: the heavy path is not for it.
		return false
	}
	return op.MaxBody > BulkThreshold && (r.ContentLength < 0 || r.ContentLength > DefaultBodyLimit)
}

// API is a built pipeline.
type API struct {
	// Router has the global steps 1 to 7 and the JSON 404 and 405. The generated
	// handlers are registered on it with BaseURL stripped of its mount point.
	Router chi.Router
	// PerOp is the middleware for steps 8 to 10. The generated code applies the
	// middlewares of its list in reverse (the last is outermost), so pass this
	// as the only element.
	PerOp func(http.Handler) http.Handler
	p     *Pipeline
	ops   map[string]apispec.Operation
	check *Validator
	dead  *deadSet // cookies whose session is gone for good (primitives-r6-5)
	// refusals counts what the rate classes refuse, per class, for the log (tenant-r18-6; budget.Refusals).
	refusals *budget.Refusals
}

// Build assembles the pipeline. It fails when the class table and the document
// disagree, so a typo in x-ctrlz-rate stops the service at start-up and not at
// the first request.
func (p *Pipeline) Build() (*API, error) {
	idx := apispec.Index(p.Ops)
	for _, op := range p.Ops {
		c, ok := ratelimit.Lookup(p.Service, op.Rate)
		if !ok {
			return nil, errors.New("httpx: unknown rate class on " + op.ID)
		}
		if c.Key == ratelimit.BySession && !op.Auth.NeedsSession() {
			return nil, errors.New("httpx: session-keyed rate class on a route without a session: " + op.ID)
		}
		// A link-keyed class is for a route that carries a bearer value and no session, and the pipeline must be able to read it.
		if c.Key == ratelimit.ByLink && (op.Auth.NeedsSession() || p.Bearer == nil) {
			return nil, errors.New("httpx: link-keyed rate class on a route with a session, or no Bearer reader: " + op.ID)
		}
		// A request that carries a session carries a verified proof, and a network
		// bucket is never charged by one: a stolen cookie would escape it by moving
		// networks, and strangers on the owner's network could fill it for the owner.
		if c.Key == ratelimit.ByNetwork && op.Auth.NeedsSession() {
			return nil, errors.New("httpx: network-keyed rate class on a route with a session: " + op.ID)
		}
		// A token reaches an operation only through the session path, so an operation that takes one has a session class and a tenant.
		if (op.Token == "read" || op.Token == "write") && !op.Auth.NeedsSession() {
			return nil, errors.New("httpx: an operation that takes an API token has no session: " + op.ID)
		}
		if op.MaxBody > BulkThreshold && op.Rate != ratelimit.BulkWrite && op.ID != ruleCreateID && !isRawBody(op) {
			return nil, errors.New("httpx: an operation with a body limit above 64 KiB is neither of the bulk-write class nor a rule create: " + op.ID)
		}
		if isRawBody(op) {
			if d := rawBodyDefect(op); d != "" {
				return nil, errors.New("httpx: " + d)
			}
		}
		if op.StepUp && p.StepUps == nil {
			return nil, errors.New("httpx: an operation asks for a step-up proof and the pipeline has no spender: " + op.ID)
		}
		if op.Pool == apispec.PoolPlace && op.Rate == ratelimit.BulkWrite {
			return nil, errors.New("httpx: an operation of the place pool is of the bulk-write class too, which charges its day budget twice: " + op.ID)
		}
		if (op.Pool == apispec.PoolAnalytics || op.Pool == apispec.PoolStream) && p.Admission == nil {
			return nil, errors.New("httpx: an analytics operation has no admission point: " + op.ID)
		}
		if op.Rate == ratelimit.BulkWrite || (op.MaxBody > BulkThreshold && !isRawBody(op)) || op.Pool == apispec.PoolPlace {
			if p.Admission == nil {
				return nil, errors.New("httpx: a heavy operation has no admission point: " + op.ID)
			}
			if !op.Auth.NeedsSession() {
				return nil, errors.New("httpx: a heavy operation without a session has no tenant for its place: " + op.ID)
			}
		}
	}
	a := &API{p: p, ops: idx, dead: newDeadSet(p.DeadCapacity), refusals: budget.NewRefusals()}
	switch {
	case p.Doc != nil:
		v, err := NewValidator(p.Doc)
		if err != nil {
			return nil, err
		}
		a.check = v
	case !p.SkipRequestCheck:
		return nil, errors.New("httpx: the pipeline has no OpenAPI document to check requests against")
	}
	r := chi.NewRouter()
	// Steps 1 to 7, in the order of the spec. Outbox is bookkeeping for the
	// strict handlers and runs after the checks that can refuse.
	r.Use(Recover(p.Log), RequestID, NoStore, BodyLimit, ClientIP(p.Strict, p.TrustedProxies), ClaimGate(p.BaseURL, p.ClaimHost, !p.PlainHTTPOrigin, HostCheck(p.Host), CSRF(p.Host, !p.PlainHTTPOrigin)), Outbox)
	r.NotFound(func(w http.ResponseWriter, r *http.Request) { Write(w, r, NotFound()) })
	r.MethodNotAllowed(func(w http.ResponseWriter, r *http.Request) { Write(w, r, BadRequest()) })
	a.Router = r
	a.PerOp = a.perOp
	return a, nil
}

// operation finds the operation of the request from the route chi matched. The
// document's paths are relative to BaseURL; the router is mounted below it.
func (a *API) operation(r *http.Request) (apispec.Operation, bool) {
	rc := chi.RouteContext(r.Context())
	if rc == nil {
		return apispec.Operation{}, false
	}
	pat := strings.TrimPrefix(rc.RoutePattern(), a.p.BaseURL)
	op, ok := a.ops[r.Method+" "+pat]
	return op, ok
}

func (a *API) perOp(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op, ok := a.operation(r)
		if !ok {
			// A route registered without a document entry. Fail closed: this is a
			// wiring bug, and serving it without its limits is worse than a 500.
			a.p.Log.Error("route without an operation in the document")
			Write(w, r, Internal())
			return
		}
		// A rule create that is not heavy keeps the default limit (spec 6.5); every other operation takes its own.
		isHeavy := heavy(op, r)
		if op.MaxBody > 0 && (isHeavy || op.MaxBody <= BulkThreshold || isRawBody(op)) {
			SetBodyLimit(r, op.MaxBody)
		}
		if declaredTooLarge(r) {
			Write(w, r, New(http.StatusRequestEntityTooLarge, CodeTooLarge))
			return
		}
		class, _ := ratelimit.Lookup(a.p.Service, op.Rate)
		ctx := r.Context()
		network, wide := Subject(ctx)
		// A client address is required: ClientIP refuses a request without one, so a
		// missing one here is a wiring bug and every network key would be "".
		if network == "" {
			Write(w, r, BadRequest())
			return
		}

		// P3 6.3 steps 1 and 2: one credential per request, and a bearer only where the operation takes one. Both are answered before
		// any lookup and charge nothing.
		cred, bearerSent := bearerCredential(r)
		if bearerSent {
			if (op.Token != "read" && op.Token != "write") || a.p.Tokens == nil {
				Write(w, r, TokenNotAllowed())
				return
			}
			if a.p.Resolver != nil && cookieValue(r, a.p.Resolver.CookieName()) != "" {
				Write(w, r, BadRequest())
				return
			}
		}

		// The page, the profile and every refusal of a route that carries a share or download link value are for one person and are
		// never kept or indexed or passed on in a Referer (P3 7.1): the headers are set before the first answer, so a refusal
		// carries them as a success does.
		if class.Key == ratelimit.ByLink {
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Robots-Tag", "noindex")
			w.Header().Set("Referrer-Policy", "no-referrer")
		}

		// Step 8: network-keyed class of the operation, or the bucket of the proof the
		// request carries when the class takes one.
		if class.Key == ratelimit.ByNetwork {
			sub := ratelimit.Subject{Network: network, Wide: wide}
			if class.ProofAlt {
				if id, subject, ok := a.proofOf(r, op); ok {
					sub.Proof, sub.ProofSubject = id, subject
				}
			}
			var heldID, heldSubject string
			if class.Held && a.p.Proof != nil {
				if id, subject, ok := a.p.Proof(r); ok {
					heldID, heldSubject = id, subject
				}
			}
			if e := a.charge(ctx, class, sub); e != nil {
				// A Held class is handed over only for a request that carries a proof the handler may find
				// holds: every other request (no marker) is refused here as before, so a flood from a network
				// never costs the account read that the handler needs to tell.
				// A class that also takes an invite link (HeldInvite) hands every plain refusal over: only the
				// handler can read the invite token, and it answers the refusal before any I/O unless the request
				// is an invite request.
				if !class.Deferred || e.Status != http.StatusTooManyRequests || (class.Held && heldID == "" && !class.HeldInvite) {
					a.refuse(w, r, e)
					return
				}
				// A deferred class hands its refusal to the handler as a value (budget.Bucket.Deferred):
				// the handler lets one request through it. Only a plain refusal is handed on; a store
				// fault or a closed client still ends the request here.
				ctx = context.WithValue(ctx, keyDeferred, e)
				r = r.WithContext(ctx)
			}
			// A class that a proof can stand in for once the handler has shown it holds (HeldProof) keeps what
			// the handler needs to charge the proof's buckets, and to give the plain token back.
			if heldID != "" || class.HeldInvite {
				plainRefused := DeferredRefusal(ctx) != nil
				plain := sub
				charged := ctx
				hp := &heldProof{}
				if heldID != "" {
					held := ratelimit.Subject{Network: network, Wide: wide, Proof: heldID, ProofSubject: heldSubject}
					// A request the plain bucket refused still costs the handler an account read before it can
					// tell whether the marker holds, and a marker is free to mint, so it is charged to the
					// marker's own buckets now: what a marker can make the service read is bounded by them.
					// Otherwise the proof's buckets are charged when the handler says the marker holds.
					heldCharged := false
					if plainRefused {
						if e := a.charge(ctx, class, held); e != nil {
							a.refuse(w, r, e)
							return
						}
						heldCharged = true
					}
					hp.marker = true
					hp.settle = func() *Error {
						if heldCharged {
							return nil
						}
						if e := a.charge(charged, class, held); e != nil {
							return e
						}
						a.p.Limiter.Refund(charged, class, plain)
						return nil
					}
				}
				if class.HeldInvite {
					// The invite is charged when the handler has shown it live, never before: a junk token is
					// free to make. Its keys are the proof keys of the class, namespaced so that no marker id
					// can meet an invite id. When the plain bucket refused, nothing was taken from it, so
					// nothing is given back.
					hp.settleInvite = func(id string) *Error {
						key := "invite:" + id
						held := ratelimit.Subject{Network: network, Wide: wide, Proof: key, ProofSubject: key}
						if e := a.charge(charged, class, held); e != nil {
							return e
						}
						if !plainRefused {
							a.p.Limiter.Refund(charged, class, plain)
						}
						return nil
					}
				}
				ctx = context.WithValue(ctx, keyHeld, hp)
				r = r.WithContext(ctx)
			}
		}

		// Step 8 for a route that carries a share or download link value (P3 7.1), BEFORE the schema check: the value is screened with
		// no I/O, and one that fails, or that is in the dead set, is the same 404 as every other refusal (junk of any length or
		// alphabet included) and charges nothing. The check is not cheap (it rebuilds the operation's schema for every request) and
		// these routes have neither a session nor a network bucket, so a check ahead of the screen would be a cost that a stranger
		// who holds no link could make the service pay without limit (p3-D4-r1-5). One that passes is charged to the class on the
		// row it names, never to the network: a value is minted only by its tenant, so a stranger holds nothing that proves anything
		// about his network. The schema check, and with it the 400 for a body that is not the document's, follows for a value that
		// was charged.
		if class.Key == ratelimit.ByLink {
			key, ok := a.p.Bearer(r, op)
			if !ok {
				// A body over the limit cannot be read for its value, and it is 413 on every route: the size says nothing of a row,
				// and what is left to read is at most the operation's limit.
				if r.Body != nil && r.Body != http.NoBody {
					var mbe *http.MaxBytesError
					if _, err := io.Copy(io.Discard, r.Body); errors.As(err, &mbe) {
						Write(w, r, New(http.StatusRequestEntityTooLarge, CodeTooLarge))
						return
					}
				}
				Write(w, r, NotFound())
				return
			}
			if a.dead.has("link:" + key) {
				Write(w, r, NotFound())
				return
			}
			if e := a.charge(ctx, class, ratelimit.Subject{Network: network, Link: key}); e != nil {
				a.refuse(w, r, e)
				return
			}
			ctx = context.WithValue(ctx, keyLinkDead, &linkDeadMark{set: a.dead, key: "link:" + key})
			r = r.WithContext(ctx)
		}

		// A route that needs a session answers 401 before it reads or checks the body. A
		// session route carries no network bucket (Build forbids one), so a request with no
		// cookie that could be ours used to be charged to nothing and still paid a read of
		// up to 64 KiB and a schema check before the 401 (round 5, tenant-r5-2). The cookie
		// is looked at first, in-process: no cookie, or one with a wrong tag or past its
		// expiry, is refused here for the price of one MAC.
		needsSession := op.Auth.NeedsSession()
		var cookie, lookupKey, tokenSession, tokenID string
		if needsSession && bearerSent {
			// Step 8 of 6.3: Screen, the dead set, then the operation's token class on the id the value names, before the body is
			// read and before the lookup, and never given back: at most its limit a minute per token, live or not.
			id, ok := a.p.Tokens.Screen(cred)
			if !ok || a.dead.has("token:"+id) {
				Write(w, r, TokenInvalid())
				return
			}
			tokenID = id
			name := ratelimit.TokenRead
			if op.Token == "write" {
				name = ratelimit.TokenWrite
			}
			tc, ok := ratelimit.Lookup(a.p.Service, name)
			if !ok {
				Write(w, r, Internal())
				return
			}
			if e := a.charge(ctx, tc, ratelimit.Subject{Token: id}); e != nil {
				a.refuse(w, r, e)
				return
			}
		} else if needsSession {
			cookie = cookieValue(r, a.p.Resolver.CookieName())
			if cookie == "" {
				Write(w, r, SessionExpired())
				return
			}
			var plausible bool
			if lookupKey, tokenSession, plausible = a.p.Resolver.Screen(cookie); !plausible {
				Write(w, r, SessionExpired())
				return
			}
			// A cookie that was looked up and found gone for good costs a map read and nothing else.
			if a.dead.has(lookupKey) {
				Write(w, r, SessionExpired())
				return
			}
			// Step 8b: the route's own class, charged to the cookie BEFORE the body is read
			// and before the lookup, and never given back. It used to be charged after the
			// lookup, on the session id, while the lookup token was refunded for a live
			// session, so a live cookie could queue any number of SessionByHash calls on the
			// pool and be refused only after each of them (primitives-r5-7). Keyed on the
			// cookie's lookup key, the class is also the bound on body reads and lookups of a
			// cookie, live or not: at most its limit per minute.
			if class.Key == ratelimit.BySession {
				if e := a.charge(ctx, class, ratelimit.Subject{Session: lookupKey}); e != nil {
					a.refuse(w, r, e)
					return
				}
			}
		}

		// Step 8a: the request against its schema (rule boundary-input). A heavy operation is checked in its slot instead
		// (serveHeavy), so no body of that size is read into memory before the work has its weight.
		if a.check != nil && !isHeavy {
			check := a.check.Check
			if isRawBody(op) {
				check = a.check.CheckRaw
			}
			if e := check(r, op.Key()); e != nil {
				a.refuse(w, r, e)
				return
			}
		}

		// Steps 8 (session-lookup) and 9: a route that needs a session.
		if needsSession && bearerSent {
			res, ok := a.resolveToken(w, r, op, class, cred, tokenID)
			if !ok {
				return
			}
			base := ctx
			ctx = res.Ctx
			r = r.WithContext(ctx)
			a.serveResolved(w, r, next, op, res, isHeavy, heavyIn{token: secret.New(cred), tokenID: tokenID, base: base})
			return
		} else if needsSession {
			lookup, _ := ratelimit.Lookup(a.p.Service, ratelimit.SessionLookup)
			sub := ratelimit.Subject{Session: lookupKey}
			if e := a.charge(ctx, lookup, sub); e != nil {
				a.refuse(w, r, e)
				return
			}
			// What a dead cookie can cost in lookups once deadSet has forgotten it (it forgets the oldest
			// at its capacity, so a holder of more dead cookies than that sends them round and round and
			// each is a lookup again): one budget per SESSION, taken before the lookup and given back
			// unless the session proved gone for good. The session id is in the body the tag covers, so it
			// cannot be changed to charge another session, no eviction resets it, and no other session's
			// cookie, of this account or another, ever touches it (primitives-r7-6; round 8, tenant-r8-3:
			// keyed on the account it let the dead cookies of one stolen session refuse every live session of
			// the owner, the ones opened after logout-all included; budget-keying: nothing that is not proof
			// of a live session may refuse one that is, and here only the session's own dead cookies fill it).
			miss, _ := ratelimit.Lookup(a.p.Service, ratelimit.SessionMiss)
			missSub := ratelimit.Subject{TokenSession: tokenSession}
			if tokenSession != "" {
				if e := a.charge(ctx, miss, missSub); e != nil {
					a.refuse(w, r, e)
					return
				}
			}
			res, err := a.p.Resolver.Resolve(ctx, cookie, op)
			if res.Live {
				a.p.Limiter.Refund(ctx, lookup, sub)
			}
			if tokenSession != "" && !res.Dead {
				a.p.Limiter.Refund(ctx, miss, missSub)
			}
			// A cookie whose session is gone for good is remembered, so the next request that
			// carries it is refused above with no lookup. There is no network bucket for misses:
			// whatever a network spends on cookies that are not proof must not refuse a cookie that is
			// (primitives-r6-5; the session-miss bucket of round 5 did, for every tenant behind a
			// shared carrier address).
			if res.Dead {
				a.dead.add(lookupKey)
			}
			if err != nil {
				a.fail(w, r, err)
				return
			}
			// Step 10: the route's own class again, on the session itself. The charge of step 8b is
			// keyed on the cookie, and every rotation (a reauth, a refresh, a new factor) issues a new
			// cookie and so a new bucket: a client that loops POST /auth/reauth with its own password
			// got 25 Argon2 runs a minute where the class says 10 (tenant-r6-5). The session id does
			// not change with the cookie, so this is the bound a rotating client meets. It is never
			// given back, and it comes after the checks that refuse for nothing, so it counts the
			// requests that reached a handler.
			if res.SessionID != "" && class.Key == ratelimit.BySession {
				if e := a.charge(ctx, class, ratelimit.Subject{SessionID: res.SessionID}); e != nil {
					a.refuse(w, r, e)
					return
				}
			}
			// The proof of an ask-every-time route (p1-auth 3.5a). The gate has already judged the session one class below the route's
			// own, so what is added is the token made for exactly this request: spent in one UPDATE of the session's own row. A
			// changePassword spends in its handler (session-setup: the handler knows who may skip the proof and must spend after its
			// strength check), so it is left alone here.
			//
			// A request with no token is refused now, for nothing. The spend itself is the last step before the handler (serveResolved
			// calls it), after the second class, the day budgets and the admission turn, so a request the pipeline itself turns away
			// (429, 503 server_busy) has not used its token and its proof (a password and a code) does not have to be made again.
			in := heavyIn{cookie: secret.New(cookie), lookupKey: lookupKey}
			if op.StepUp && op.Auth != apispec.SessionSetup {
				if stepUpCredential(r) == "" {
					a.refuse(w, r, New(http.StatusForbidden, CodeStepUpRequired))
					return
				}
				in.spend = func(w http.ResponseWriter, r *http.Request, res Resolved) bool { return a.spendStepUp(w, r, op, res) }
			}
			in.base = ctx
			ctx = res.Ctx
			r = r.WithContext(ctx)
			a.serveResolved(w, r, next, op, res, isHeavy, in)
			return
		}
		next.ServeHTTP(w, r)
	})
}

// stepUpTarget is the text a step-up token is bound to: the method and the path of the matched route with its parameters filled in
// from the request, in the form a client names in `for` (below BaseURL, no query).
func (a *API) stepUpTarget(r *http.Request, op apispec.Operation) string {
	// The route context and not chi.URLParam(r, ...): the request goes to no callee the netcut lint cannot read (validate.go reads it the same way).
	rc := chi.RouteContext(r.Context())
	return op.Method + " " + apispec.Fill(op.Path, func(n string) string {
		if rc != nil {
			for i, k := range rc.URLParams.Keys {
				if k == n && i < len(rc.URLParams.Values) {
					return rc.URLParams.Values[i]
				}
			}
		}
		return ""
	})
}

// stepUpCredential reads the step-up header of a request: a token of our own that is shown once and means nothing to anyone else, and not a
// client address. It is the one reader, so the netcut lint lists this function and no other.
func stepUpCredential(r *http.Request) string { return r.Header.Get(StepUpHeader) }

// spendStepUp is the pipeline step of p1-auth 3.5a. A missing header costs no database call. A fault of the database is a server
// fault and not a refusal: the token is not used up, and the client may send the same request again.
func (a *API) spendStepUp(w http.ResponseWriter, r *http.Request, op apispec.Operation, res Resolved) bool {
	tok := stepUpCredential(r)
	if tok == "" {
		a.refuse(w, r, New(http.StatusForbidden, CodeStepUpRequired))
		return false
	}
	ok, err := a.p.StepUps.Spend(res.Ctx, a.stepUpTarget(r, op), tok)
	if err != nil {
		a.fail(w, r, err)
		return false
	}
	if !ok {
		a.refuse(w, r, New(http.StatusForbidden, CodeStepUpRequired))
		return false
	}
	return true
}

// resolveToken is steps 8 to 10 of the token path (P3 6.3), after the operation's token class has been charged: the token-miss
// charge, the lookup with its gates, the miss given back for a live token whatever a gate then decides, the dead set for a value
// that is gone for good, and then token-tenant on the tenant the lookup found and the operation's own class on the token. It
// writes the refusal itself and returns false.
func (a *API) resolveToken(w http.ResponseWriter, r *http.Request, op apispec.Operation, class ratelimit.Class, cred, id string) (Resolved, bool) {
	ctx := r.Context()
	miss, ok := ratelimit.Lookup(a.p.Service, ratelimit.TokenMiss)
	if !ok {
		Write(w, r, Internal())
		return Resolved{}, false
	}
	missSub := ratelimit.Subject{Token: id}
	if e := a.charge(ctx, miss, missSub); e != nil {
		a.refuse(w, r, e)
		return Resolved{}, false
	}
	res, err := a.p.Tokens.Resolve(ctx, cred, op, ClientIPFrom(ctx))
	if res.Live {
		a.p.Limiter.Refund(ctx, miss, missSub)
	}
	if res.Dead {
		a.dead.add("token:" + id)
	}
	if err != nil {
		a.fail(w, r, err)
		return Resolved{}, false
	}
	// Step 10: the tenant's bound that all its tokens share, then the operation's own class on the token (so bulk-write is ten a
	// minute for each token, and its day budget, charged later on the tenant, holds across tokens and sessions). Neither is given back.
	if tt, ok := ratelimit.Lookup(a.p.Service, ratelimit.TokenTenant); ok && res.Tenant != "" {
		if e := a.charge(ctx, tt, ratelimit.Subject{Tenant: res.Tenant}); e != nil {
			a.refuse(w, r, e)
			return Resolved{}, false
		}
	} else {
		Write(w, r, Internal())
		return Resolved{}, false
	}
	if res.SessionID == "" || class.Key != ratelimit.BySession {
		return res, true
	}
	if e := a.charge(ctx, class, ratelimit.Subject{SessionID: res.SessionID}); e != nil {
		a.refuse(w, r, e)
		return Resolved{}, false
	}
	return res, true
}

// bearerCredential reads the credential of an `Authorization: Bearer` header: the text after the scheme, which is matched
// without regard to case. ok is false for no header and for a scheme that is not Bearer, which this service does not read.
func bearerCredential(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const scheme = "Bearer "
	if len(h) < len(scheme) || !strings.EqualFold(h[:len(scheme)], scheme) {
		return "", false
	}
	return h[len(scheme):], true
}

// serveResolved runs a request whose principal is settled, by session or by token: the second class of the operation, the day
// budget of a link, then the heavy path or the ordinary one. ctx of r already carries the principal.
func (a *API) serveResolved(w http.ResponseWriter, r *http.Request, next http.Handler, op apispec.Operation, res Resolved, isHeavy bool, in heavyIn) {
	ctx := r.Context()
	// A second class of the operation, charged on the tenant of the live session (x-ctrlz-rate-also).
	if op.Also != "" {
		if e := a.chargeTenantClass(ctx, res, op.Also); e != nil {
			a.refuse(w, r, e)
			return
		}
	}
	// A route that makes a share or download link spends the tenant's day budget of links too (P3 9.1): it bounds how many
	// row ids can ever pass the check of a value, whatever the number of sessions the tenant holds.
	if op.Rate == ratelimit.LinkWrite {
		if e := a.chargeTenantDay(ctx, res, ratelimit.LinkCreate); e != nil {
			a.refuse(w, r, e)
			return
		}
	}
	// The block page keeps the same rule: its day budget bounds the profile and page blobs the compiler makes for a tenant.
	if op.Rate == ratelimit.PageWrite {
		if e := a.chargeTenantDay(ctx, res, ratelimit.PageCreate); e != nil {
			a.refuse(w, r, e)
			return
		}
	}
	if isRawBody(op) {
		limitRawBody(w, r, rawBodyPace())
	}
	if isHeavy {
		a.serveHeavy(w, r, next, op, res, in)
		return
	}
	if op.Pool == apispec.PoolStream {
		// A Real-Time stream (p5-analytics 6.2): it holds its own place (the handler takes it and answers 409 realtime_limit
		// when there is none) and no ordinary turn, because a turn held for 30 minutes would be a connection of the 8 for ever.
		// It writes to the connection itself, so no answer spill sits in front of it.
		if in.spend != nil && !in.spend(w, r, res) {
			return
		}
		next.ServeHTTP(w, r)
		return
	}
	if a.p.Admission != nil && res.Tenant != "" {
		// An ordinary operation of a tenant answers through answerWriter: a big answer is spilled to a file and
		// sent from here, so a client that does not read holds disk, counted per tenant, and no memory (answer.go).
		hold := &answerHold{adm: a.p.Admission, tenant: res.Tenant}
		defer hold.releaseAll()
		aw := &answerWriter{w: w, hold: hold, dir: a.p.Admission.Dir()}
		defer aw.close()
		r = r.WithContext(context.WithValue(ctx, keyAnswer, hold))
		_, setWrite := deadlinesOf(w)
		// A turn of the tenant's ordinary requests (p2-B3-r13-1): the rate classes count for each session, so
		// without it one account's sessions fill the 16 connections. The line holds no connection, the turn
		// ends with the handler, and the file of a spilled answer is sent after it, so a slow reader holds neither.
		// An analytics operation takes none: the reader takes the tenant's analytics turn for each of its calls, and a page of
		// slow ClickHouse statements must not hold an ordinary turn (p5-analytics 6.2, "It takes no ordinary turn").
		turn := func() {}
		if op.Pool != apispec.PoolAnalytics {
			var err error
			if turn, err = a.p.Admission.Ordinary(ctx, res.Tenant); err != nil {
				if ctx.Err() != nil {
					a.refuse(w, r, &Error{Status: StatusClientClosedRequest, Code: "client_closed_request"})
					return
				}
				a.refuse(w, r, busy())
				return
			}
		}
		func() {
			defer turn()
			// The spend comes last, inside the turn, and a refusal goes through aw like a handler's own answer.
			if in.spend != nil && !in.spend(aw, r, res) {
				return
			}
			next.ServeHTTP(aw, r)
		}()
		aw.finish(a, r, setWrite)
		return
	}
	if in.spend != nil && !in.spend(w, r, res) {
		return
	}
	next.ServeHTTP(w, r)
}

// refuse writes a refusal. A client that left while its request was being read
// gets the bare 499 of fail, and nothing else is a server fault.
func (a *API) refuse(w http.ResponseWriter, r *http.Request, e *Error) {
	if e.Status == StatusClientClosedRequest {
		w.WriteHeader(StatusClientClosedRequest)
		return
	}
	Write(w, r, e)
}

// charge takes one token and returns the refusal to send, or nil. A fail-closed
// class with Valkey down is 503 sms_unavailable: the only such classes are the SMS ones (otp-send, otp-send-user).
func (a *API) charge(ctx context.Context, c ratelimit.Class, s ratelimit.Subject) *Error {
	d, err := a.p.Limiter.Allow(ctx, c, s)
	switch {
	case err != nil && ctx.Err() != nil:
		// The client left while the limiter was being asked: nobody reads the answer, and it is not a fault of
		// the service. This case comes first: Limiter.Allow turns every backend error into ErrUnavailable for a
		// fail-closed class, so a client that left during the call of an SMS route would otherwise be counted as a
		// 503 sms_unavailable and hide the real outages in that noise (tenant-r12-2).
		return &Error{Status: StatusClientClosedRequest, Code: "client_closed_request"}
	case errors.Is(err, ratelimit.ErrUnavailable):
		// The SMS classes say so; the other fail-closed class (link-create, P3 9.1) is a bound on rows and says only that the
		// service cannot count.
		if strings.HasPrefix(c.Name, "otp-send") {
			return New(http.StatusServiceUnavailable, CodeSMSUnavailable)
		}
		return New(http.StatusServiceUnavailable, CodeServiceUnavailable)
	case err != nil:
		// An empty key is a wiring bug; refuse rather than skip the limit.
		a.p.Log.Error("rate limit could not be applied", logattr.Enum("class", c.LogName()))
		return Internal()
	case !d.Allowed:
		a.noteRefusal(c)
		return RateLimited(d.RetryAfter)
	}
	return nil
}

// noteRefusal counts a refusal of a rate class and, when its count reaches a power of two, writes one closed line:
// the class, the kind of key it counts on and the count, no address and no key (tenant-r18-6, D64
// net-bucket-numbers: the numbers of the network buckets are set from this data at the P4b gate).
func (a *API) noteRefusal(c ratelimit.Class) {
	b, ok := budget.Find(budget.RateClass, budget.Service(a.p.Service), c.Name)
	if !ok || a.p.Log == nil {
		return
	}
	if n, due := a.refusals.Note(b); due {
		a.p.Log.Warn("a rate class refused a request", logattr.Enum("bucket", b.LogName()), logattr.Enum("key_kind", b.KeyKind()), logattr.Int("refusals", int(n)))
	}
}

func cookieValue(r *http.Request, name string) string {
	c, err := r.Cookie(name)
	if err != nil {
		return ""
	}
	return c.Value
}

// ParamError is the ErrorHandlerFunc of the generated wrapper: a path or query
// parameter that failed to bind. The text names the parameter and the value, so
// it is dropped; the client gets bad_request.
func (a *API) ParamError(w http.ResponseWriter, r *http.Request, _ error) { Write(w, r, BadRequest()) }

// RequestError is the strict server's handler for a body that did not decode.
// A body over the limit surfaces here as *http.MaxBytesError.
func (a *API) RequestError(w http.ResponseWriter, r *http.Request, err error) {
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		Write(w, r, New(http.StatusRequestEntityTooLarge, CodeTooLarge))
		return
	}
	Write(w, r, BadRequest())
}

// ResponseError is the strict server's handler for an error a handler returned.
// Anything that is not an *Error or a mapped store error becomes 500, and the
// log line carries the class only: the error text of an unknown error may hold
// request data.
func (a *API) ResponseError(w http.ResponseWriter, r *http.Request, err error) {
	a.fail(w, r, err)
}

// StatusClientClosedRequest is the status nginx made up for a client that left
// before the answer, and the one the access logs of a proxy in front of this
// service expect. It is not a failure of the server and is never logged as one.
const StatusClientClosedRequest = 499

// fail answers a handler's or resolver's error. A client that dropped the
// connection while a database call was running makes that call return
// context.Canceled, and the request context is done: that is the client's own
// doing, so it gets a bare 499 (nobody reads it) and no WARN line and no 5xx for
// the log reader to take for a server fault (round 4, tenant-r4-3). A Canceled
// with a live request context is the server's own (shutdown, a derived context)
// and is a 503 like a deadline.
func (a *API) fail(w http.ResponseWriter, r *http.Request, err error) {
	if e := writeFault(w, r, err); e != nil && e.Status >= 500 {
		a.p.Log.Warn("request failed", logattr.Int("status", e.Status), logattr.Enum("code", failCodeOf(e.Code)), logattr.RequestID(RequestIDFrom(r.Context())))
	}
}

// writeFault is the one place an error of a dependency becomes a response, for the handler path (fail)
// and for the Host and Origin checks, which ask a source that can fail. A caller that left gets the bare
// 499 and the function returns nil; anything else is written through FromError and the error sent is
// returned, so the caller can log a 5xx. A path that wrote its own Write(FromError(err)) would answer
// 503 to a client that went away: the sibling of tenant-r12-2 that round 16 put in the Host and Origin
// checks (round 17, tenant-r17-8). TestAHostSourceThatFindsTheCallerGoneAnswers499 holds the Host and Origin checks to it.
func writeFault(w http.ResponseWriter, r *http.Request, err error) *Error {
	if errors.Is(err, context.Canceled) && r.Context().Err() != nil {
		w.WriteHeader(StatusClientClosedRequest)
		return nil
	}
	e := FromError(err)
	Write(w, r, e)
	return e
}

// chargeBulkTenant charges the tenant's day budget of the bulk-write class (spec 8.1). A refusal is the answer: 429
// rate_limited.
func (a *API) chargeBulkTenant(ctx context.Context, res Resolved) *Error {
	return a.chargeTenantDay(ctx, res, ratelimit.BulkWriteTenant)
}

// chargeTenantDay charges a class that counts a whole tenant (bulk-write-tenant, link-create) for the tenant of the resolved session.
func (a *API) chargeTenantDay(ctx context.Context, res Resolved, class string) *Error {
	if res.Tenant == "" {
		// Such an operation always has a live session, whose resolver names the tenant: a missing one is a wiring bug.
		return Internal()
	}
	c, ok := ratelimit.Lookup(a.p.Service, class)
	if !ok {
		return Internal()
	}
	return a.charge(ctx, c, ratelimit.Subject{Tenant: res.Tenant})
}

// chargeTenantClass charges a second class of an operation to the tenant of the live session: 429 rate_limited when it is spent.
func (a *API) chargeTenantClass(ctx context.Context, res Resolved, name string) *Error {
	if res.Tenant == "" {
		return Internal()
	}
	c, ok := ratelimit.Lookup(a.p.Service, name)
	if !ok {
		return Internal()
	}
	return a.charge(ctx, c, ratelimit.Subject{Tenant: res.Tenant})
}

// busy is the refusal of a heavy request that has no room: 503 server_busy (spec 6.5, Refusals and tokens).
func busy() *Error {
	return New(http.StatusServiceUnavailable, CodeServerBusy).WithRetry(5 * time.Second)
}

// heavyIn is what serveHeavy needs from the steps before it.
type heavyIn struct {
	// cookie is the session cookie itself, a secret.String so that no verb over a heavyIn prints it.
	cookie    secret.String
	lookupKey string
	// token and tokenID are the credential and the token id of a request made with an API token, in place of cookie and lookupKey.
	token   secret.String
	tokenID string
	// base is the context of the request before the principal of the first resolve was put on it: the work resolves again
	// from it, so the principal it ends with is the fresh one and no stale one is under it.
	base context.Context
	// spend, when set, is the step-up spend of an ask-every-time route (p1-auth 3.5a). It is the last step before the handler, after every
	// refusal the pipeline can still make (the second class, the day budgets, the place, the queue, a cut body), so a request the pipeline turns
	// away has not used its token (AU2-r2-1). It takes the principal the caller ends with: the heavy path resolves again.
	spend func(w http.ResponseWriter, r *http.Request, res Resolved) bool
}

// weightOf is the weight of the work of a heavy operation, the most live memory its worst legal and its worst hostile
// request may hold in the work step (6.5 property 8). size is the size of the spooled body. A test holds each shape of the
// table under its weight.
func weightOf(op apispec.Operation, size int64) int64 {
	switch op.ID {
	case "importProfile":
		// An import decodes the logo of a block page too (P4b 13.2): the worst image of 1,024 by 1,024 pixels holds about
		// 4 MiB decoded and the encoder as much again, and what is left of the weight is the request's own copies, so an
		// import of up to 1 MiB weighs what an export does and one above it keeps its 48.
		if size > 1<<20 {
			return admission.WeightLarge
		}
		return admission.WeightExport
	case "uploadAsset":
		// The logo of POST /assets is decoded and written again as PNG, in the work pool like an import (P4b 13.2).
		return admission.WeightExport
	case "uploadFolderRules":
		if size > 1<<20 {
			return admission.WeightLarge
		}
		// A one-rule file still merges into the whole profile: UploadRules reads every rule of it (up to 10,000), keeps a
		// copy of each in a map and builds two more maps of them, 22 MiB live at the longest legal values whatever the
		// size of the file (p2-B3-r9-6). So the body does not size it below the export's weight.
		return admission.WeightExport
	case "exportAnalyticsLogs":
		// The CSV of the Activity Log holds the whole file (up to 15 MiB, so that a failure in the middle is an ordinary error answer)
		// beside one block of 2,000 rows from the reader, which the driver holds twice (a row can carry a 253 byte name and a 1 KiB CNAME
		// chain, about 2 KiB in Go), the names of the block and the cells of the line being written: about 25 MiB live at the longest
		// legal rows, which 16 MiB did not cover (C12-r1-7).
		return admission.WeightExport
	case "exportProfile", "exportFolderRules", "duplicateProfile":
		return admission.WeightExport
	}
	return admission.WeightSmall
}

// serveHeavy is the path of a heavy request, in the order of 6.5: the place, the day token, the body spooled to a file, the
// queue, the work inside the slot, the slot given back, the answer sent from the file, the place given back. The session
// and the classes were settled before it is called, so a request that is refused for them has held nothing.
func (a *API) serveHeavy(w http.ResponseWriter, r *http.Request, next http.Handler, op apispec.Operation, res Resolved, in heavyIn) {
	adm := a.p.Admission
	ctx := r.Context()
	setRead, setWrite := deadlinesOf(w)
	// Every answer of this function goes through refuse: the server's own WriteTimeout runs from the headers and a body, a
	// queue wait or a slow answer outlives it, so the write deadline is moved to a fresh one first (6.5 property 3). Without
	// it a 503 after the 120 s queue wait, or a 400 after a slow body, is written past the deadline and the client sees a
	// closed connection and no status (p2-B3-r9-1, r9-5). The answer written from the file sets its own, earned one.
	refuse := func(e *Error) {
		setWrite(earnedDeadline(connNow(), writeBase, 0))
		a.refuse(w, r, e)
	}
	if res.Tenant == "" {
		refuse(Internal())
		return
	}
	// 2. The place: one for the tenant, so what a tenant can hold is one file, one queue entry and one slot whatever its
	// sessions, members and connections. It is given back when this function returns, which is when the answer is sent.
	releasePlace, err := adm.Place(res.Tenant)
	if err != nil {
		refuse(busy())
		return
	}
	defer releasePlace()
	// 3. The day token, once, after the place. It is given back only for a refusal that is the server's own (the queue wait
	// and a disk that cannot be written): a slow or cut body keeps it spent.
	paid := op.Rate == ratelimit.BulkWrite
	if paid {
		if e := a.chargeBulkTenant(ctx, res); e != nil {
			refuse(e)
			return
		}
	}
	giveBack := func() {
		if c, ok := ratelimit.Lookup(a.p.Service, ratelimit.BulkWriteTenant); ok && paid {
			a.p.Limiter.Refund(context.WithoutCancel(ctx), c, ratelimit.Subject{Tenant: res.Tenant})
		}
	}
	refuseBusy := func() {
		giveBack()
		refuse(busy())
	}
	sp, err := newSpool(adm.Dir())
	if err != nil {
		refuseBusy()
		return
	}
	defer sp.close()

	// 4. Spool in: the body goes to the file in chunks of 32 KiB, with a deadline the bytes themselves earn.
	var size int64
	if r.Body != nil && r.Body != http.NoBody {
		start := time.Now()
		base := adm.ReadBase()
		if base <= 0 {
			base = readBase
		}
		n, err := copyIn(sp, r.Body, start, base, setRead)
		if err != nil {
			var mbe *http.MaxBytesError
			var ne net.Error
			switch {
			case errors.Is(err, errSpoolWrite):
				refuseBusy()
			case errors.As(err, &mbe):
				refuse(New(http.StatusRequestEntityTooLarge, CodeTooLarge))
			case errors.As(err, &ne) && ne.Timeout():
				// A body cut by its own read deadline is 400 (6.5 property 3). It comes before the context check: net/http
				// cancels the request context when a read of the connection fails, so a stalled client would else be a
				// 499 that nobody reads (p2-B3-r9-1).
				refuse(BadRequest())
			case ctx.Err() != nil:
				refuse(clientGone())
			default:
				refuse(BadRequest())
			}
			return
		}
		size = n
	}

	// 5. The queue: first in first out for the weight of the work. It ends at 120 s, and a client that leaves leaves it.
	slot, err := adm.Acquire(ctx, weightOf(op, size))
	switch {
	case err == nil:
	case ctx.Err() != nil:
		refuse(clientGone())
		return
	case errors.Is(err, admission.ErrQueueWait):
		refuseBusy()
		return
	default:
		refuse(Internal())
		return
	}
	defer slot()

	// 6. The work, inside the slot, with its answer in the file.
	sw, failed := a.work(w, r, next, op, sp, size, in)
	// 7. Give the slot back: from here on only the connection and the file are held while the client reads.
	slot()
	switch {
	case failed == nil:
	case errors.Is(failed, errSpoolWrite):
		refuseBusy()
		return
	default:
		refuse(Internal())
		return
	}

	// 8. Spool out: status, length and the file, with a deadline the bytes sent earn. A cut answer closes the connection:
	// the length it declared is not met, which net/http answers by closing.
	if sw.status == 0 {
		sw.status = http.StatusOK
	}
	w.Header().Set("Content-Length", strconv.FormatInt(sw.size, 10))
	start := time.Now()
	setWrite(earnedDeadline(start, writeBase, 0))
	w.WriteHeader(sw.status)
	_ = copyOut(w, sp, sw.size, start, setWrite)
}

// work is step 6: under a deadline, resolve the session again, read the file into one buffer of its known size, scan its
// shape, check it, and run the handler with the answer going to the file. The error it returns is the file's or the size
// of the answer; every other refusal is an answer like any, written to the file.
func (a *API) work(w http.ResponseWriter, r *http.Request, next http.Handler, op apispec.Operation, sp *spoolFile, size int64, in heavyIn) (*spoolWriter, error) {
	wctx, cancel := context.WithTimeout(in.base, a.p.Admission.WorkLimit())
	defer cancel()
	var raw []byte
	if size > 0 {
		var err error
		if raw, err = sp.readAll(size); err != nil {
			return nil, err
		}
	}
	sw, err := newSpoolWriter(w, sp)
	if err != nil {
		return nil, err
	}
	finish := func() (*spoolWriter, error) { return sw, sw.err }
	r = r.WithContext(wctx)

	// 10. Authority is fresh: a body may take minutes to arrive, so the session is resolved again before anything is read or
	// written with it. No lookup token is charged for it, and a refusal is not refunded.
	var res Resolved
	if !in.token.IsZero() {
		res, err = a.p.Tokens.Resolve(wctx, in.token.Reveal(), op, ClientIPFrom(wctx))
		if res.Dead {
			a.dead.add("token:" + in.tokenID)
		}
	} else {
		res, err = a.p.Resolver.Resolve(wctx, in.cookie.Reveal(), op)
		if res.Dead {
			a.dead.add(in.lookupKey)
		}
	}
	if err != nil {
		a.fail(sw, r, err)
		return finish()
	}
	r = r.WithContext(res.Ctx)

	if a.check != nil {
		if e := a.checkHeavy(r, op, raw); e != nil {
			a.refuse(sw, r, e)
			return finish()
		}
	}
	if raw != nil {
		r.Body = io.NopCloser(bytes.NewReader(raw))
		r.ContentLength = size
	}
	if in.spend != nil && !in.spend(sw, r, res) {
		return finish()
	}
	next.ServeHTTP(sw, r)
	if wctx.Err() != nil && sw.status == 0 {
		// A handler that gave up at the deadline and wrote nothing.
		a.refuse(sw, r, Unavailable())
	}
	return finish()
}

// deadlineSetter is the part of the server's ResponseWriter that moves the deadlines of its connection. No writer is wrapped
// between the server and the pipeline, so the server's own is the one that is asked; a writer that has none (a test
// recorder) gives functions that do nothing, and the request is then read with the server's own deadlines.
type deadlineSetter interface {
	SetReadDeadline(time.Time) error
	SetWriteDeadline(time.Time) error
}

func deadlinesOf(w http.ResponseWriter) (setRead, setWrite func(time.Time)) {
	d, ok := w.(deadlineSetter)
	if !ok {
		return func(time.Time) {}, func(time.Time) {}
	}
	return func(t time.Time) { _ = d.SetReadDeadline(t) }, func(t time.Time) { _ = d.SetWriteDeadline(t) }
}

// checkHeavy is the schema check of a heavy request, on the bytes of the spooled body: UTF-8, the shape of the raw text,
// then the compiled schema of the operation (Validator.CheckHeavy). A body that fails any of them is 400.
func (a *API) checkHeavy(r *http.Request, op apispec.Operation, raw []byte) *Error {
	if raw != nil && !utf8.Valid(raw) {
		return BadRequest()
	}
	return a.check.CheckHeavy(r, op.Key(), raw)
}

// proofOf is the proof a ProofAlt class charges instead of the network: the bearer value of the operation when its tag
// checks, else the device marker.
func (a *API) proofOf(r *http.Request, op apispec.Operation) (id, subject string, ok bool) {
	if a.p.TokenProof != nil {
		if id, subject, ok := a.p.TokenProof(r, op); ok {
			return id, subject, true
		}
	}
	if a.p.Proof != nil {
		return a.p.Proof(r)
	}
	return "", "", false
}

// PeekBody reads the body of r, which BodyLimit has already capped, and puts it back, so that a proof can be read from it
// before the schema check does the same. A body that cannot be read (over its limit, a client that left) is returned with
// ok false and the error is kept for the next reader, so the refusal is the one it always was (413, 499).
func PeekBody(r *http.Request) (raw []byte, ok bool) {
	if r.Body == nil || r.Body == http.NoBody {
		return nil, false
	}
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		r.Body = io.NopCloser(io.MultiReader(bytes.NewReader(raw), errReader{err}))
		return nil, false
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	return raw, true
}

// errReader gives back the error a body read ended with.
type errReader struct{ err error }

func (e errReader) Read([]byte) (int, error) { return 0, e.err }

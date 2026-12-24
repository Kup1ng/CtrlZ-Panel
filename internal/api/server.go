package api

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Kup1ng/CtrlZ-Panel/api"
	"github.com/Kup1ng/CtrlZ-Panel/internal/admission"
	"github.com/Kup1ng/CtrlZ-Panel/internal/afterwork"
	"github.com/Kup1ng/CtrlZ-Panel/internal/api/gen"
	"github.com/Kup1ng/CtrlZ-Panel/internal/apispec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/apitoken"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/audit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/bearer"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/login"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/marker"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/otp"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/passkey"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/password"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/phonechange"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/pwstrength"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/session"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/throttle"
	"github.com/Kup1ng/CtrlZ-Panel/internal/auth/ticket"
	"github.com/Kup1ng/CtrlZ-Panel/internal/budget"
	"github.com/Kup1ng/CtrlZ-Panel/internal/cachex"
	"github.com/Kup1ng/CtrlZ-Panel/internal/claimlink"
	"github.com/Kup1ng/CtrlZ-Panel/internal/endpoints"
	"github.com/Kup1ng/CtrlZ-Panel/internal/httpx"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/locations"
	"github.com/Kup1ng/CtrlZ-Panel/internal/profiles"
	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// Deps is what the tenant API needs. The routes of later work packages take
// more fields; none of them is a database pool, which stays inside the store.
type Deps struct {
	Log      *slog.Logger
	Store    *store.Store
	Sessions *session.Manager
	Limiter  *ratelimit.Limiter
	// Keys holds the api's key domains (user_totp, otp_delivery, auth_mac, doh_token). New
	// refuses to build without them: a route that needed a missing domain would
	// fail at its first request, in front of a user, instead of at start-up.
	Keys *keyring.Ring
	// Invites holds the public keys that open invite links (pub_invite_sign, D67). The api can open a link and cannot make
	// one. New refuses to build without it, so a missing file stops the start-up and not the first invitee.
	Invites *keyring.PublicRing
	// Hasher is the process's Argon2 hasher and its concurrency gate.
	Hasher *password.Hasher
	// PanelHost is CTRLZ_PANEL_HOST, used until domain_settings.panel_host is set
	// (spec 7.2, finding 12).
	PanelHost string
	// ClaimHost is CTRLZ_CLAIM_HOST, the name of the claim link (D82, P3 7.5): a name of its own with an A record and no AAAA, so a
	// dual-stack browser reaches the panel over IPv4. Empty means the service has no claim link: the press route answers 404 and a link
	// is not shown.
	ClaimHost string
	// Strict is true in every environment but test: a request without X-Forwarded-For is refused.
	Strict bool
	// PlainHTTPOrigin accepts an http Origin on the service's own host: a development run over plain http only
	// (tenant-r18-18). The zero value is the strict one.
	PlainHTTPOrigin bool
	// TrustedProxies are the peers that may set X-Forwarded-For (CTRLZ_TRUSTED_PROXY).
	TrustedProxies []netip.Prefix
	// Now is the clock of the public-config cache and of the OTP, login and
	// phone-change services; nil means the wall clock.
	Now func() time.Time
	// OTPOptions lets a test fix the code the OTP service makes.
	OTPOptions []otp.Option
	// StrengthUnauthenticated lets a test replace the scoring gate of the routes
	// whose caller holds a proof and no session (primitives-r3-6); nil builds the
	// production one.
	StrengthUnauthenticated *pwstrength.Checker
	// Strength lets a test replace the scoring gate of the signed-in routes; nil
	// builds the production one.
	Strength *pwstrength.Checker
	// After runs the work a handler owes once its floor has passed (afterwork). Nil builds the
	// production queue; a test passes its own to hold the work until it has looked at what the
	// request did on its own.
	After afterwork.Runner
	// Locations is where the write path learns which locations exist and which a profile may use (spec 4.1); nil builds
	// the production one, which reads the tables the tenant role may read.
	Locations locations.LocationCatalog
	// Admission is the admission point of the heavy operations (spec 6.5); nil makes one from SpoolDir.
	Admission *admission.Admission
	// SpoolDir is the directory of the spool files of the heavy operations (CTRLZ_SPOOL_DIR). It is emptied at start and
	// must be writable, or the service does not start. Empty makes a private directory under the system's temporary one,
	// which only a test may rely on: the app refuses an empty one outside the test environment.
	SpoolDir string
	// Analytics is the reader of ClickHouse the routes of P5 8.2 use (NewAnalyticsPort). Nil builds one with no ClickHouse behind it: the
	// status route and every Postgres read work, and each statement is analytics_unavailable.
	Analytics AnalyticsPort
	// Geo is the GeoIP reader behind the city and ISP of an Authorized IP and a Plain DNS claim (place.go; p6-catalog 10.3). Nil means the
	// files are not mounted: the two fields are absent and the page hides the columns.
	Geo Geo
	// Draining is closed when the process starts to shut down. A Real-Time stream lives up to 30 minutes and the request context is not
	// cancelled by http.Server.Shutdown, so without it an open stream would hold the shutdown until its own end (C12-r1-4). Nil is a
	// channel that never closes.
	Draining <-chan struct{}
}

// Server implements the generated strict interface.
type Server struct {
	d Deps
	// stepOps are the operations of the tenant document, which a reauth call matches its `for` against (p1-auth 3.5a).
	stepOps []apispec.Operation
	cfg     *cachex.Loader[store.PublicConfig]
	// freeDNS is the 5 s cache of the route without a login that tells whether free DNS is on (p4-nodes 9.3).
	freeDNS *cachex.Loader[store.PublicFreeDNS]
	auth    store.AuthLookups
	now     func() time.Time

	keys          *keyring.Ring
	hasher        *password.Hasher
	strength      *pwstrength.Checker
	strengthAnon  *pwstrength.Checker // reset/complete and register, after their proof is checked; its own gate (primitives-r3-6)
	throttle      *throttle.Service
	tickets       *ticket.Service
	otp           *otp.Service
	markers       *marker.Service
	login         *login.Service
	phoneChange   *phonechange.Service
	passkeys      *passkey.Provider
	after         afterwork.Runner       // what a floored handler owes after its answer: failed-login trail rows (tenant-r13-2)
	prof          *profiles.Env          // the one write path of a profile (spec 3)
	ep            *endpoints.Env         // the one write path of Endpoints, groups, schedules and clients (P3 spec 3)
	bearer        *bearer.Signer         // the share and download link values (P3 spec 6.2, 7)
	claimLinks    *claimlink.Signer      // the claim link values (P3 spec 7.5)
	claimEndpoint *ratelimit.LocalBudget // claim-link-endpoint: 20 confirmed presses an hour for one Endpoint
	claimTenant   *ratelimit.LocalBudget // claim-link-tenant: 60 confirmed presses an hour for one tenant
	cat           locations.LocationCatalog
	docs          *httpx.Validator // the schema check of a document (spec 6.2)
	ruleCounts    ruleCountCache   // rules of a profile at a version, for GET /profiles (p2-B3-r14-1)
	an            AnalyticsPort    // the reader of statistics and logs (P5 6.1)
	streamT       streamTimings    // the clocks of a Real-Time stream; a test shortens them
}

var _ gen.StrictServerInterface = (*Server)(nil)

// New builds the tenant API: the pipeline of spec 2.3 around the generated
// router, mounted at /api. health serves /healthz and /readyz and everything
// else outside /api.
func New(d Deps, health httpx.Health) (http.Handler, error) {
	h, _, err := build(d, health)
	return h, err
}

// publicTurn is Env.Turn of the three public link routes: the turn of an ordinary request for the tenant the value belongs to,
// taken before a connection (p3-D6-r1-7). No turn is 503 server_busy; a client that left is its own error and is not counted as a fault.
func publicTurn(adm *admission.Admission) func(context.Context, uuid.UUID) (func(), error) {
	return func(ctx context.Context, tenant uuid.UUID) (func(), error) {
		release, err := adm.Ordinary(ctx, tenant.String())
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			return nil, httpx.New(http.StatusServiceUnavailable, httpx.CodeServerBusy).WithRetry(5 * time.Second)
		}
		return release, nil
	}
}

// build is New that also hands back the Server, which a test reads the proof decisions of (tokenProof) off.
func build(d Deps, health httpx.Health) (http.Handler, *Server, error) {
	if d.Now == nil {
		d.Now = appclock.Now
	}
	if d.Keys == nil || d.Hasher == nil {
		return nil, nil, errors.New("api: Keys and Hasher are required")
	}
	// Every Endpoint seals its DoH token and every resolver view opens it. A ring without the domain would answer 500 at the first
	// Endpoint in front of a tenant, so it fails here, as a missing auth_mac does (P3 11.5; p3-D6-r1-6).
	if err := d.Keys.Require(keyring.DomainDOHToken); err != nil {
		return nil, nil, fmt.Errorf("api: %w", err)
	}
	if d.Invites == nil {
		return nil, nil, errors.New("api: Invites (the public key of invite_sign) is required")
	}
	if d.Log == nil {
		// The caches say their own failures to it (cachex.Config.Log is required, round 16).
		return nil, nil, errors.New("api: Log is required")
	}
	ops, err := apispec.Parse(api.Tenant(), ratelimit.Tenant)
	if err != nil {
		return nil, nil, err
	}
	// Every operation says what an API token may do with it, and the ones a token may call are in exactly one group (P3 6.5).
	for _, op := range ops {
		if err := apispec.CheckToken(ratelimit.Tenant, op); err != nil {
			return nil, nil, err
		}
	}
	auth := d.Store.Auth()
	cfg := newConfigCache(auth.PublicConfig, d.Now, d.Log)
	tickets := ticket.New(auth).WithSealing(d.Keys, d.Now)
	// The refusals of the throttle scopes and of the OTP caps are counted in one place per process, so the numbers
	// of the P4b gate come from data (tenant-r18-6 and -19; D64 net-bucket-numbers).
	refusals := budget.NewRefusals()
	capLog := throttle.CapRefusalLog(d.Log, refusals)
	otpSvc, err := otp.New(auth, d.Keys, cfg.Get, append([]otp.Option{otp.WithClock(d.Now), otp.WithCapRefusalHook(func() { capLog(budget.CapOTPIssue) })}, d.OTPOptions...)...)
	if err != nil {
		return nil, nil, err
	}
	markers := marker.New(d.Keys, d.Now)
	strength := d.Strength
	if strength == nil {
		strength = pwstrength.New()
	}
	strengthAnon := d.StrengthUnauthenticated
	if strengthAnon == nil {
		strengthAnon = pwstrength.NewUnauthenticated()
	}
	after := d.After
	if after == nil {
		after = afterwork.New(0, 0, 0).WithLog(d.Log)
	}
	cat := d.Locations
	if cat == nil {
		cat = locations.Store{}
	}
	adm := d.Admission
	if adm == nil {
		if adm, err = admission.New(admission.Config{Dir: d.SpoolDir}); err != nil {
			return nil, nil, err
		}
	}
	docs, err := httpx.NewValidator(api.Tenant())
	if err != nil {
		return nil, nil, err
	}
	br, err := bearer.New(d.Keys, d.Now)
	if err != nil {
		return nil, nil, err
	}
	cl, err := claimlink.New(d.Keys)
	if err != nil {
		return nil, nil, err
	}
	claimEndpoint, err := ratelimit.NewLocalBudget(ratelimit.Tenant, ratelimit.ClaimLinkEndpoint)
	if err != nil {
		return nil, nil, err
	}
	claimTenant, err := ratelimit.NewLocalBudget(ratelimit.Tenant, ratelimit.ClaimLinkTenant)
	if err != nil {
		return nil, nil, err
	}
	an := d.Analytics
	if an == nil {
		if an, err = defaultAnalytics(d.Store, d.Now); err != nil {
			return nil, nil, err
		}
	}
	s := &Server{
		an: an, streamT: defaultStreamTimings(),
		after: after,
		prof:  &profiles.Env{Catalog: cat, Clock: d.Now}, ep: &endpoints.Env{Clock: d.Now, Keys: d.Keys, Catalog: cat, Bearer: br, ClaimLinks: cl, Turn: publicTurn(adm)}, bearer: br, claimLinks: cl, claimEndpoint: claimEndpoint, claimTenant: claimTenant, cat: cat, docs: docs,
		d: d, cfg: cfg, freeDNS: newFreeDNSCache(auth.FreeDNSPublic, d.Now, d.Log), auth: auth, now: d.Now, keys: d.Keys, hasher: d.Hasher, strength: strength, strengthAnon: strengthAnon,
		throttle: throttle.NewUser(auth, d.Keys).WithCeilingHook(throttle.CeilingLog(d.Log)).WithRefusalHook(throttle.RefusalLog(d.Log, refusals)), tickets: tickets, otp: otpSvc, markers: markers,
		login: &login.Service{
			DB: d.Store, Auth: auth, OTP: otpSvc, Sessions: d.Sessions, Tickets: tickets, Markers: markers, Config: cfg.Get, Now: d.Now,
		},
		phoneChange: &phonechange.Service{DB: d.Store, OTP: otpSvc, Markers: markers, Sessions: d.Sessions, Config: cfg.Get, Now: d.Now},
		passkeys:    passkey.NewProvider(ceremonyConfig(cfg, d.PanelHost)),
		stepOps:     ops,
	}

	pl := &httpx.Pipeline{
		Log: d.Log, Strict: d.Strict, PlainHTTPOrigin: d.PlainHTTPOrigin, TrustedProxies: d.TrustedProxies, Limiter: d.Limiter, Service: ratelimit.Tenant, Ops: ops,
		Doc:      api.Tenant(),
		Resolver: resolver{m: d.Sessions}, BaseURL: "/api/v1",
		Proof: markers.RequestProof(marker.User), TokenProof: s.tokenProof, Bearer: s.linkKey,
		Tokens:    tokenReader{r: apitoken.Resolver{Signer: br, Auth: auth}, now: d.Now, touch: newTokenToucher(d.Store)},
		Host:      panelHost(s.cfg, d.PanelHost),
		ClaimHost: claimHost(d.ClaimHost),
		Admission: adm,
		StepUps:   tenantStepUps{db: d.Store, m: d.Sessions},
	}
	built, err := pl.Build()
	if err != nil {
		return nil, nil, err
	}
	strict := gen.NewStrictHandlerWithOptions(s, nil, gen.StrictHTTPServerOptions{
		RequestErrorHandlerFunc: built.RequestError, ResponseErrorHandlerFunc: built.ResponseError,
	})
	gen.HandlerWithOptions(strict, gen.ChiServerOptions{
		BaseURL: "/v1", BaseRouter: built.Router,
		Middlewares:      []gen.MiddlewareFunc{built.PerOp},
		ErrorHandlerFunc: built.ParamError,
	})
	root := chi.NewRouter()
	root.Mount("/api", built.Router)
	root.Handle("/*", health.Handler())
	return root, s, nil
}

// ---------------------------------------------------------------------------
// Routes

// GetAuthConfig is GET /auth/config.
func (s *Server) GetAuthConfig(ctx context.Context, _ gen.GetAuthConfigRequestObject) (gen.GetAuthConfigResponseObject, error) {
	c, err := s.cfg.Get(ctx)
	if err != nil {
		return nil, err
	}
	return gen.GetAuthConfig200JSONResponse{
		RegistrationMode: gen.PublicConfigRegistrationMode(c.RegistrationMode),
		SmsAvailable:     c.SMSAvailable,
		PasskeyEnabled:   c.PasskeyEnabled,
	}, nil
}

// setCookies sends cookies on the response of the request in ctx.
func setCookies(ctx context.Context, cs ...*http.Cookie) {
	for _, c := range cs {
		if c == nil { // a marker that was not due
			continue
		}
		httpx.SetCookie(ctx, c)
	}
}

// RefreshSession is POST /auth/refresh (spec 3.4).
func (s *Server) RefreshSession(ctx context.Context, _ gen.RefreshSessionRequestObject) (gen.RefreshSessionResponseObject, error) {
	// The refresh cookie is read from the request, which the strict interface does
	// not pass; the middleware stored the request's cookie header in the context.
	cookie := httpx.CookieFrom(ctx, session.CookieRefresh)
	res, err := s.d.Sessions.Refresh(ctx, cookie, httpx.ClientIPFrom(ctx))
	if err != nil {
		return nil, err
	}
	switch res.Outcome {
	case session.RefreshRotated:
		setCookies(ctx, res.Issued.Cookies()...)
		return gen.RefreshSession204Response{}, nil
	case session.RefreshGrace:
		return gen.RefreshSession204Response{}, nil
	}
	// Expired or reused: end the browser's login too, then 401.
	setCookies(ctx, session.ClearPanel()...)
	return nil, httpx.SessionExpired()
}

// Logout is POST /auth/logout.
func (s *Server) Logout(ctx context.Context, _ gen.LogoutRequestObject) (gen.LogoutResponseObject, error) {
	p, _ := session.From(ctx)
	err := s.d.Store.WithTenant(ctx, p.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		out, err := s.d.Sessions.Apply(tx, session.EventLogout, session.Actor{User: p.UserID, Session: p.SessionID})
		if err != nil {
			return err
		}
		return audit.Tenant(tx, p.UserID, httpx.ClientIPFrom(tx.Context()), audit.Logout{Count: out.Ended})
	})
	if err != nil {
		return nil, err
	}
	setCookies(ctx, session.ClearPanel()...)
	return gen.Logout204Response{}, nil
}

// LogoutAll is POST /auth/logout-all.
func (s *Server) LogoutAll(ctx context.Context, _ gen.LogoutAllRequestObject) (gen.LogoutAllResponseObject, error) {
	p, _ := session.From(ctx)
	err := s.d.Store.WithTenant(ctx, p.TenantID, store.TxOpts{}, func(tx store.Tx) error {
		out, err := s.d.Sessions.Apply(tx, session.EventLogoutAll, session.Actor{User: p.UserID, Session: p.SessionID})
		if err != nil {
			return err
		}
		return audit.Tenant(tx, p.UserID, httpx.ClientIPFrom(tx.Context()), audit.LogoutAll{Count: out.Ended})
	})
	if err != nil {
		return nil, err
	}
	setCookies(ctx, session.ClearPanel()...)
	return gen.LogoutAll204Response{}, nil
}

// claimHost is the HostSource of the claim host: nil when none is configured, so the gate is off and the route is the 404 of every
// path the pipeline does not know.
func claimHost(host string) httpx.HostSource {
	if host == "" {
		return nil
	}
	return httpx.StaticHost(host)
}

// Package apispec reads the two extensions every operation of the Panel's
// OpenAPI documents carries (spec 2.2):
//
//	x-ctrlz-auth: what the request must hold before the handler runs
//	x-ctrlz-rate: the rate class it is charged to
//
// and, on the state-changing operations of the admin document that P7 adds, a third (p7-admin-ops 13.2 X1):
//
//	x-ctrlz-audit: the one audit event the operation's flow writes
//
// The routers read them at start-up to build their middleware, and a test reads
// the same documents and fails when an operation lacks one, so a new route
// cannot go live unauthenticated or unmetered by omission. One reader serves
// both, which is why it is a package and not a test helper.
package apispec

import (
	"bytes"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/ratelimit"
)

// Auth is the value of x-ctrlz-auth.
type Auth string

// The values. The tenant API uses the first four and the admin API the last four,
// with None shared (spec 14.2, 15.2).
const (
	None         Auth = "none"          // no session; a ticket or refresh cookie may still be checked by the handler
	Session      Auth = "session"       // a live, unrestricted session
	SessionSetup Auth = "session-setup" // a live session, also while restricted (one-time password)
	Reauth       Auth = "reauth"        // a session with a reauth window newer than 2 hours (session.ProofWindow, D88)

	AdminSetup Auth = "admin-setup" // an admin session, also while the account is in setup
	Admin      Auth = "admin"       // an admin session of a ready account
	AdminFresh Auth = "admin-fresh" // a ready admin session with a TOTP check inside the 2 hour window (session.ProofWindow, D88)
)

// valid says which values each service accepts.
func valid(s ratelimit.Service, a Auth) bool {
	switch s {
	case ratelimit.Tenant:
		return a == None || a == Session || a == SessionSetup || a == Reauth
	case ratelimit.Admin:
		return a == None || a == AdminSetup || a == Admin || a == AdminFresh
	}
	return false
}

// NeedsSession is true for every value that resolves a session.
func (a Auth) NeedsSession() bool { return a != None }

// Operation is one route with the metadata the pipeline needs.
type Operation struct {
	ID     string
	Method string // upper case
	Path   string // as written in the document, with {name} parameters; relative to the server URL
	Auth   Auth
	Rate   string
	// Also is a second rate class the pipeline charges for the operation, on the tenant of the live session (x-ctrlz-rate-also): the
	// claim routes spend the tenant's hourly claim budget besides their own class (P3 spec 4.5). Empty for most.
	Also string
	// MaxBody is the body limit in bytes. Zero means the default of 16 KiB
	// (spec 2.3). Only the passkey finish routes raise it.
	MaxBody int64
	// Token, Lock and Outbox are the three extensions of the P2 routes (spec 8.1): what an API token may do (enforced from
	// P3), how the operation meets the lock of a profile, and which outbox rows it writes. Only the tenant document
	// carries them.
	Token  string
	Lock   string
	Outbox string
	// Tags are the OpenAPI tags of the operation. The operations an API token may call carry exactly one of PublicGroups.
	Tags []string
	// StepUp is x-ctrlz-step-up: each (D88, p1-auth 3.5a): the operation asks for a single-use proof made for this very request, and
	// the 2 hour window does not serve it. Auth is kept as written, so every class lint and table still sees reauth or admin-fresh.
	StepUp bool
	// Audit is x-ctrlz-audit (p7-admin-ops 13.2 X1): the action of the one audit_log row the operation writes ("plan.update"). Empty when the
	// operation does not declare one; only an admin-fresh operation that is not a GET may, since a read writes no row and every other
	// state change of the console is fresh by construction. The document and the typed events of internal/auth/audit are held equal by the
	// flow tests of the packages that build the routes.
	Audit string
	// Pool is x-ctrlz-pool (p5-analytics 6.2): which admission path the operation takes. "ordinary" (the default, written or not) is
	// a turn of the tenant's ordinary requests; "place" is the heavy path of P2 6.5 (one place, the spool, the work pool) for a
	// request that is not of the bulk-write class; "analytics" takes no ordinary turn because the reader takes the tenant's
	// analytics turn itself; "stream" is a Real-Time stream, which holds one of the tenant's stream places and no turn between polls.
	Pool string
}

// The values of x-ctrlz-pool.
const (
	PoolOrdinary  = "ordinary"
	PoolPlace     = "place"
	PoolAnalytics = "analytics"
	PoolStream    = "stream"
)

// GateAuth is the class the session gate applies. A step-up operation never reads the window, so it is gated one class below its own
// (reauth as session, admin-fresh as admin) and the proof the pipeline spends is what the request must hold. Any other operation is
// gated as it is written.
func (o Operation) GateAuth() Auth {
	if !o.StepUp {
		return o.Auth
	}
	switch o.Auth {
	case Reauth:
		return Session
	case AdminFresh:
		return Admin
	}
	return o.Auth
}

// Key is what the router looks an operation up by: the method and the path
// pattern relative to the server URL.
func (o Operation) Key() string { return o.Method + " " + o.Path }

type rawOp struct {
	ID      string   `yaml:"operationId"`
	Tags    []string `yaml:"tags"`
	Auth    string   `yaml:"x-ctrlz-auth"`
	Rate    string   `yaml:"x-ctrlz-rate"`
	Also    string   `yaml:"x-ctrlz-rate-also"`
	MaxBody int64    `yaml:"x-ctrlz-max-body"`
	Token   string   `yaml:"x-ctrlz-token"`
	Lock    string   `yaml:"x-ctrlz-lock"`
	Outbox  string   `yaml:"x-ctrlz-outbox"`
	StepUp  string   `yaml:"x-ctrlz-step-up"`
	Audit   string   `yaml:"x-ctrlz-audit"`
	Pool    string   `yaml:"x-ctrlz-pool"`
}

type document struct {
	Paths map[string]map[string]yaml.Node `yaml:"paths"`
}

// methods of an OpenAPI path item that are operations. The other keys
// (parameters, summary, servers) are skipped.
func isMethod(k string) bool {
	switch k {
	case "get", "put", "post", "delete", "patch":
		return true
	}
	return false
}

// Parse reads the operations of an OpenAPI document that run behind the /api
// pipeline. Operations tagged "health" live at the server root (/healthz,
// /readyz) outside the pipeline and are not returned. Every other operation must
// carry both extensions with values this service knows; the first problem is
// returned with the operation named, never with request data.
//
// The result is sorted by key so the order is stable.
func Parse(doc []byte, service ratelimit.Service) ([]Operation, error) {
	var d document
	dec := yaml.NewDecoder(bytes.NewReader(doc))
	if err := dec.Decode(&d); err != nil {
		return nil, fmt.Errorf("apispec: %w", err)
	}
	var out []Operation
	seen := map[string]bool{}
	for path, item := range d.Paths {
		for method, node := range item {
			if !isMethod(method) {
				continue
			}
			var raw rawOp
			if err := node.Decode(&raw); err != nil {
				return nil, fmt.Errorf("apispec: %s %s: %w", method, path, err)
			}
			if isHealth(raw.Tags) {
				continue
			}
			op := Operation{ID: raw.ID, Method: upper(method), Path: path, Auth: Auth(raw.Auth), Rate: raw.Rate, Also: raw.Also, MaxBody: raw.MaxBody, Token: raw.Token, Lock: raw.Lock, Outbox: raw.Outbox, Tags: raw.Tags}
			if op.ID == "" {
				return nil, fmt.Errorf("apispec: %s has no operationId", op.Key())
			}
			if seen[op.ID] {
				return nil, fmt.Errorf("apispec: operationId %s is used twice", op.ID)
			}
			seen[op.ID] = true
			if op.Auth == "" {
				return nil, fmt.Errorf("apispec: %s (%s) has no x-ctrlz-auth", op.ID, op.Key())
			}
			if !valid(service, op.Auth) {
				return nil, fmt.Errorf("apispec: %s has x-ctrlz-auth %q, which %s does not accept", op.ID, op.Auth, service)
			}
			if op.Rate == "" {
				return nil, fmt.Errorf("apispec: %s (%s) has no x-ctrlz-rate", op.ID, op.Key())
			}
			if _, ok := ratelimit.Lookup(service, op.Rate); !ok {
				return nil, fmt.Errorf("apispec: %s has x-ctrlz-rate %q, which %s does not have", op.ID, op.Rate, service)
			}
			if op.Also != "" {
				if c, ok := ratelimit.Lookup(service, op.Also); !ok || c.Key != ratelimit.BySession || !op.Auth.NeedsSession() {
					return nil, fmt.Errorf("apispec: %s has x-ctrlz-rate-also %q, which is not a session-keyed class of %s on a route with a session", op.ID, op.Also, service)
				}
			}
			if op.MaxBody < 0 {
				return nil, fmt.Errorf("apispec: %s has a negative x-ctrlz-max-body", op.ID)
			}
			switch raw.Pool {
			case "", PoolOrdinary:
				op.Pool = PoolOrdinary
			case PoolPlace, PoolAnalytics, PoolStream:
				// A pool other than the ordinary one is a tenant's path, so the operation needs a session (or a token that names one).
				if !op.Auth.NeedsSession() {
					return nil, fmt.Errorf("apispec: %s has x-ctrlz-pool %q and x-ctrlz-auth %q: a pool is a tenant's, so the operation needs a session", op.ID, raw.Pool, op.Auth)
				}
				op.Pool = raw.Pool
			default:
				return nil, fmt.Errorf("apispec: %s has x-ctrlz-pool %q, want ordinary, place, analytics or stream", op.ID, raw.Pool)
			}
			if raw.StepUp != "" {
				if err := checkStepUp(op, raw.StepUp); err != nil {
					return nil, err
				}
				op.StepUp = true
			}
			if raw.Audit != "" {
				if err := checkAudit(service, op, raw.Audit); err != nil {
					return nil, err
				}
				op.Audit = raw.Audit
			}
			out = append(out, op)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Key() < out[j].Key() })
	return out, nil
}

// auditEventRE is the grammar of an audit action: a noun, a dot and a verb or state, in lower case with underscores ("claim.suspend",
// "user.password_reissue"). It is the shape of every Action() of internal/auth/audit.
var auditEventRE = regexp.MustCompile(`^[a-z][a-z0-9_]*\.[a-z][a-z0-9_]*$`)

// checkAudit refuses an x-ctrlz-audit that cannot be true: a value that is not an action name, one on the tenant document (the tenant's trail
// is written by the flow, not declared by the route), one on a GET (it writes no row), and one on an operation that is not admin-fresh.
func checkAudit(service ratelimit.Service, op Operation, v string) error {
	switch {
	case !auditEventRE.MatchString(v):
		return fmt.Errorf("apispec: %s has x-ctrlz-audit %q, which is not an action name like noun.verb", op.ID, v)
	case service != ratelimit.Admin:
		return fmt.Errorf("apispec: %s declares x-ctrlz-audit, which only the admin document has", op.ID)
	case op.Method == "GET":
		return fmt.Errorf("apispec: %s is a GET and declares x-ctrlz-audit: a read writes no audit row", op.ID)
	case op.Auth != AdminFresh:
		return fmt.Errorf("apispec: %s has x-ctrlz-audit and x-ctrlz-auth %q: only an admin-fresh operation changes state", op.ID, op.Auth)
	}
	return nil
}

// checkStepUp refuses a marker that cannot work. Only "each" exists. A GET changes nothing and so asks for no proof. The marker rides on
// reauth or admin-fresh because those are the classes whose gate it replaces; changePassword is the one session-setup exception because
// its handler, not the pipeline, decides who may skip the proof (p1-auth 4.4). An API token has no session row to hold a proof, so a
// marked operation takes none.
func checkStepUp(op Operation, v string) error {
	if v != "each" {
		return fmt.Errorf("apispec: %s has x-ctrlz-step-up %q, want each", op.ID, v)
	}
	if op.Method == "GET" {
		return fmt.Errorf("apispec: %s is a GET and declares x-ctrlz-step-up", op.ID)
	}
	switch {
	case op.Auth == Reauth, op.Auth == AdminFresh:
	case op.Auth == SessionSetup && op.ID == "changePassword":
	default:
		return fmt.Errorf("apispec: %s has x-ctrlz-step-up and x-ctrlz-auth %q: only reauth and admin-fresh (and changePassword) may", op.ID, op.Auth)
	}
	if op.Token != "" && op.Token != "none" {
		return fmt.Errorf("apispec: %s has x-ctrlz-step-up and takes an API token, which has no session to hold a proof", op.ID)
	}
	return nil
}

// Fill writes the path parameters of a document path into it ("/xray-configs/{id}:reveal" with id=7 is "/xray-configs/7:reveal"). The
// pipeline fills the matched route with the values chi parsed; a client fills the same path with the ids it holds, so both sides spell
// the target of a step-up proof the same way.
func Fill(path string, param func(string) string) string {
	var b strings.Builder
	for {
		i := strings.IndexByte(path, '{')
		if i < 0 {
			break
		}
		j := strings.IndexByte(path[i:], '}')
		if j < 0 {
			break
		}
		b.WriteString(path[:i])
		b.WriteString(param(path[i+1 : i+j]))
		path = path[i+j+1:]
	}
	b.WriteString(path)
	return b.String()
}

// MatchTarget finds the step-up operation a client names with {method, path}. It compares segment by segment: a {name} segment (with any
// literal prefix or suffix, as in {id}:reveal) takes one or more characters of an id, never a slash, a percent sign or a dot-dot, so
// "%2F" and ".." cannot smuggle a second route into a parameter. Only operations that carry the marker match.
func MatchTarget(ops []Operation, method, path string) (Operation, bool) {
	if len(path) == 0 || path[0] != '/' {
		return Operation{}, false
	}
	segs := strings.Split(path, "/")
	for _, op := range ops {
		if !op.StepUp || op.Method != method {
			continue
		}
		pat := strings.Split(op.Path, "/")
		if len(pat) != len(segs) {
			continue
		}
		ok := true
		for i := range pat {
			if !matchSegment(pat[i], segs[i]) {
				ok = false
				break
			}
		}
		if ok {
			return op, true
		}
	}
	return Operation{}, false
}

func matchSegment(pat, seg string) bool {
	i := strings.IndexByte(pat, '{')
	if i < 0 {
		return pat == seg
	}
	j := strings.IndexByte(pat, '}')
	prefix, suffix := pat[:i], pat[j+1:]
	if !strings.HasPrefix(seg, prefix) || !strings.HasSuffix(seg, suffix) || len(seg) < len(prefix)+len(suffix)+1 {
		return false
	}
	v := seg[len(prefix) : len(seg)-len(suffix)]
	if v == ".." || v == "." {
		return false
	}
	for k := 0; k < len(v); k++ {
		c := v[k]
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '~', c == '-':
		default:
			return false
		}
	}
	return true
}

func isHealth(tags []string) bool {
	for _, t := range tags {
		if t == "health" {
			return true
		}
	}
	return false
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' {
			b[i] = c - 32
		}
	}
	return string(b)
}

// Index maps Key to the operation.
func Index(ops []Operation) map[string]Operation {
	m := make(map[string]Operation, len(ops))
	for _, o := range ops {
		m[o.Key()] = o
	}
	return m
}

// CheckP2 fails an operation of the tenant document without the three extensions of spec 8.1, or with a value that is not
// one of theirs, so a new route cannot go live without declaring what a token may do, how it meets the lock and what it
// writes to the outbox.
func CheckP2(op Operation) error {
	in := func(v string, ok ...string) bool {
		for _, o := range ok {
			if v == o {
				return true
			}
		}
		return false
	}
	switch {
	case !in(op.Token, "none", "read", "write"):
		return fmt.Errorf("apispec: %s has no valid x-ctrlz-token", op.ID)
	case !in(op.Lock, "none", "guard", "lock", "unlock"):
		return fmt.Errorf("apispec: %s has no valid x-ctrlz-lock", op.ID)
	case !in(op.Outbox, "none", "profile", "profile+endpoint_set", "endpoint_set"):
		return fmt.Errorf("apispec: %s has no valid x-ctrlz-outbox", op.ID)
	}
	return nil
}

// PublicGroups are the groups of the public API (P3 6.5, Plan "API و اسکلت"): the tag that names the group of each operation an
// API token may call. Analytics has no operation before P5. The Default Rule is an option of a profile and has no route of its own,
// so its operations are Options.
func PublicGroups() []string {
	return []string{"profiles", "options", "filters", "services", "rule-folders", "custom-rules", "locations", "endpoints",
		"authorized-ips", "service-categories", "analytics", "account", "block-page"}
}

// CheckToken fails an operation whose x-ctrlz-token is missing or not one of none, read and write, and one that takes a token
// without being able to: the token path resolves a principal that has a tenant and a user and no session, so only a plain
// session operation (not a reauth one, which asks for a window a token cannot have) may take one, and a read token is for a GET.
// An operation an API token may call carries exactly one tag of PublicGroups (the group it is documented under). The admin service
// takes no token at all: every operation of its document says none.
func CheckToken(service ratelimit.Service, op Operation) error {
	switch op.Token {
	case "none":
		return nil
	case "read", "write":
	default:
		return fmt.Errorf("apispec: %s has no valid x-ctrlz-token", op.ID)
	}
	if service != ratelimit.Tenant {
		return fmt.Errorf("apispec: %s takes an API token, which the %s service does not accept", op.ID, service)
	}
	if op.Auth != Session {
		return fmt.Errorf("apispec: %s takes an API token and has x-ctrlz-auth %q: a token has no session and no reauth window", op.ID, op.Auth)
	}
	if op.Token == "read" && op.Method != "GET" {
		return fmt.Errorf("apispec: %s is %s and declares a read token: a read token is for a GET", op.ID, op.Method)
	}
	groups := map[string]bool{}
	for _, g := range PublicGroups() {
		groups[g] = true
	}
	n := 0
	for _, t := range op.Tags {
		if groups[t] {
			n++
		}
	}
	if n != 1 {
		return fmt.Errorf("apispec: %s takes an API token and has %d of the public group tags, want exactly one", op.ID, n)
	}
	return nil
}

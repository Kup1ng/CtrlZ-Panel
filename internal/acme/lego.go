package acme

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/acme/api"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/dns01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/log"
	"github.com/go-acme/lego/v5/registration"

	"github.com/Kup1ng/CtrlZ-Panel/internal/certcheck"
)

// init is "process start" in 5.3 step 1: lego follows a CNAME of the challenge name by asking a resolver, and the
// worker's firewall lets it ask only the pinned ones for names the spec lists (S2). The switch is read at each use, so it
// is set before any lego code can run, and the logger of lego is discarded at the same moment: its lines hold domain
// names and account URLs, and our own lines carry the order id, the CA and the state only.
func init() {
	_ = os.Setenv("LEGO_DISABLE_CNAME_SUPPORT", "true")
	log.SetDefault(slog.New(slog.DiscardHandler))
}

// legoConnector is the Connector over lego. hc is the ACME class's client of internal/fetch (HTTPClient), which holds
// the host list, the address rule, the proxy and the 2 minute time: lego never dials by itself.
type legoConnector struct {
	hc *http.Client
	// directory answers the URL of a CA. It is always directoryURL in a binary; a test gives its own to point the same code
	// at a CA that runs inside the test.
	directory func(CA) (string, bool)
}

// NewLegoConnector returns the Connector. hc must be fetch.Client.HTTPClient() of the ACME class, never a client made
// here, so no request of the issuer goes round the rules of 6.5.
func NewLegoConnector(hc *http.Client) (Connector, error) {
	if hc == nil {
		return nil, errors.New("acme: the ACME class client is nil")
	}
	return &legoConnector{hc: hc, directory: directoryURL}, nil
}

// directoryURL is the compiled-in preset of a CA (5.1). A lab build may replace it for every CA (directory_lab.go).
func directoryURL(ca CA) (string, bool) {
	if u := labDirectory(); u != "" {
		return u, true
	}
	switch ca {
	case LetsEncrypt:
		return lego.DirectoryURLLetsEncrypt, true
	case LetsEncryptStaging:
		return lego.DirectoryURLLetsEncryptStaging, true
	case ZeroSSL:
		return lego.DirectoryURLZeroSSL, true
	}
	return "", false
}

// profileOf is the ACME profile of a CA: Let's Encrypt's `classic` (5.1); the others have none.
func profileOf(ca CA) string {
	if ca == LetsEncrypt || ca == LetsEncryptStaging {
		return "classic"
	}
	return ""
}

type legoUser struct {
	key crypto.Signer
	reg *acme.ExtendedAccount
}

func (u *legoUser) GetEmail() string                       { return "" }
func (u *legoUser) GetRegistration() *acme.ExtendedAccount { return u.reg }
func (u *legoUser) GetPrivateKey() crypto.Signer           { return u.key }

func (c *legoConnector) client(ca CA, key crypto.Signer, kid string) (*lego.Client, error) {
	dir, ok := c.directory(ca)
	if !ok {
		return nil, &CAError{Kind: FailRefused, Detail: "unknown CA"}
	}
	u := &legoUser{key: key}
	if kid != "" {
		u.reg = &acme.ExtendedAccount{Location: kid}
	}
	cfg := lego.NewConfig(u)
	cfg.CADirURL = dir
	cfg.HTTPClient = c.hc
	cfg.Certificate.Timeout = fetchTimeout
	return lego.NewClient(cfg)
}

// fetchTimeout is lego's per-request time inside Obtain; the client's own 2 minute limit is the hard one.
const fetchTimeout = 90 * time.Second

func (c *legoConnector) Directory(ctx context.Context, ca CA) (DirInfo, error) {
	// A key that registers nothing: NewClient reads the directory, and the metadata is all that is asked of it.
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return DirInfo{}, err
	}
	cl, err := c.client(ca, k, "")
	if err != nil {
		return DirInfo{}, classify(err)
	}
	m := cl.GetServerMetadata()
	return DirInfo{TermsURL: m.TermsOfService, EABRequired: m.ExternalAccountRequired}, nil
}

func (c *legoConnector) Register(ctx context.Context, ca CA, key crypto.Signer, eab *EAB) (string, error) {
	cl, err := c.client(ca, key, "")
	if err != nil {
		return "", classify(err)
	}
	var acct *acme.ExtendedAccount
	if eab != nil {
		acct, err = cl.Registration.RegisterWithExternalAccountBinding(ctx, registration.RegisterEABOptions{TermsOfServiceAgreed: true, Kid: eab.Kid, HmacEncoded: eab.HMAC.Reveal()})
	} else {
		acct, err = cl.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
	}
	if err != nil {
		return "", classify(err)
	}
	return acct.Location, nil
}

func (c *legoConnector) Session(ctx context.Context, ca CA, key crypto.Signer, kid string, relay Relay) (Session, error) {
	cl, err := c.client(ca, key, kid)
	if err != nil {
		return nil, classify(err)
	}
	// The relay answers the challenge, and the pre-check returns true at once: Present returned only after every NS node
	// of the table answered the value (5.3 step 5), so validation may start. No DNS query is made here (S2).
	pre := dns01.WrapPreCheck(func(context.Context, string, string, string, dns01.PreCheckFunc) (bool, error) { return true, nil })
	if relay != nil { // a deactivation needs no challenge
		if err := cl.Challenge.SetDNS01Provider(relay, pre); err != nil {
			return nil, classify(err)
		}
	}
	dir, _ := c.directory(ca) // client() has answered it
	return &legoSession{cl: cl, hc: c.hc, dir: dir}, nil
}

type legoSession struct {
	cl *lego.Client
	hc *http.Client
	// dir is the directory of the session's CA, for caDate.
	dir string
}

func (s *legoSession) Obtain(ctx context.Context, r ObtainRequest) (string, error) {
	req := certificate.ObtainRequest{
		Domains:    r.Names,
		PrivateKey: r.Key,
		Bundle:     true,
		Profile:    r.Profile,
	}
	if r.ReplacesPEM != "" {
		if chain, err := certcheck.ParseChain([]byte(r.ReplacesPEM)); err == nil {
			if id, err := api.MakeARICertID(chain[0]); err == nil {
				req.ReplacesCertID = id
			}
		}
	}
	res, err := s.cl.Certificate.Obtain(ctx, req)
	if err != nil {
		return "", obtainError(err)
	}
	if res == nil || len(res.Certificate) == 0 {
		return "", &CAError{Kind: FailRefused, Detail: "no certificate in the answer"}
	}
	return string(res.Certificate), nil
}

func (s *legoSession) Revoke(ctx context.Context, chainPEM string, reason RevokeReason) error {
	rc := reason.RFC5280()
	err := s.cl.Certificate.RevokeWithReason(ctx, []byte(chainPEM), &rc)
	if err == nil {
		return nil
	}
	ce := classify(err)
	if ce.aboutTheCertificate() {
		// The CA's clock decides whether a refusal came after the row's own end (5.5), so its Date header is read
		// from the directory the client already trusts.
		ce.CADate = s.caDate(ctx)
	}
	return ce
}

// caDate reads the Date header of the CA's directory; zero when it cannot be read.
func (s *legoSession) caDate(ctx context.Context) time.Time {
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, s.dir, nil)
	if err != nil {
		return time.Time{}
	}
	resp, err := s.hc.Do(req)
	if err != nil {
		return time.Time{}
	}
	defer resp.Body.Close()
	t, err := http.ParseTime(resp.Header.Get("Date"))
	if err != nil {
		return time.Time{}
	}
	return t
}

func (s *legoSession) RenewalStart(ctx context.Context, chainPEM string) (time.Time, bool, error) {
	chain, err := certcheck.ParseChain([]byte(chainPEM))
	if err != nil {
		return time.Time{}, false, err
	}
	ri, err := s.cl.Certificate.GetRenewalInfo(ctx, chain[0])
	if err != nil {
		if errors.Is(err, api.ErrNoARI) {
			return time.Time{}, false, nil
		}
		return time.Time{}, false, classify(err)
	}
	return ri.SuggestedWindow.Start, true, nil
}

func (s *legoSession) Deactivate(ctx context.Context) error {
	if err := s.cl.Registration.DeleteRegistration(ctx); err != nil {
		return classifyAccount(err)
	}
	return nil
}

// obtainError is what Obtain hands the order code. lego wraps the error of Present (fmt.Errorf with %w, and a DomainsError
// that unwraps to each name's error), so the relay's own two answers are found through the chain and returned as they are:
// the order code reads NodesNotReadyError to put the order in waiting_node and errUnwantedName to end it as names_unwanted,
// and neither is a word of the CA. Everything else is the CA's and is classified.
func obtainError(err error) error {
	var nn *NodesNotReadyError
	if errors.As(err, &nn) {
		return nn
	}
	if errors.Is(err, errUnwantedName) {
		return errUnwantedName
	}
	return classify(err)
}

// classify maps what lego returned to a CAError. It reads types and statuses, never the text of an error, because the
// text of a lego error holds a URL.
func classify(err error) *CAError { return classifyIn(err, false) }

// classifyAccount is classify for a call about the account itself, where `unauthorized` means the key is not the account's and
// not that a validation failed.
func classifyAccount(err error) *CAError { return classifyIn(err, true) }

func classifyIn(err error, account bool) *CAError {
	if err == nil {
		return nil
	}
	var ce *CAError
	if errors.As(err, &ce) {
		return ce
	}
	var pd *acme.ProblemDetails
	if errors.As(err, &pd) {
		return &CAError{Kind: kindOfProblem(pd, account), Detail: pd.Type + " " + pd.Detail}
	}
	var rl *acme.RateLimitedError
	if errors.As(err, &rl) {
		return &CAError{Kind: FailRateLimited}
	}
	var ne net.Error
	if errors.Is(err, context.DeadlineExceeded) || errors.As(err, &ne) {
		return &CAError{Kind: FailUnreachable}
	}
	// lego's own "unable to communicate with the API server" wraps the transport's error, which is not always a
	// net.Error (a refused dial of fetch's guard is not one).
	if strings.Contains(err.Error(), "unable to communicate") {
		return &CAError{Kind: FailUnreachable}
	}
	return &CAError{Kind: FailRefused}
}

func kindOfProblem(pd *acme.ProblemDetails, account bool) FailKind {
	if pd.HTTPStatus == http.StatusTooManyRequests {
		return FailRateLimited
	}
	switch pd.Type {
	case acme.RateLimitedErrorType:
		return FailRateLimited
	case acme.UserActionRequiredErrorType:
		return FailTermsNeeded
	case acme.ExternalAccountRequiredErrorType:
		return FailEABNeeded
	case acme.AlreadyRevokedErrorType:
		return FailAlreadyRevoked
	case acme.AccountDoesNotExistErrorType:
		return FailAccountMismatch
	case acme.UnauthorizedErrorType:
		if !account {
			return FailValidation // a failed validation of a name is an `unauthorized` problem
		}
		if strings.Contains(strings.ToLower(pd.Detail), "deactivated") {
			return FailAccountDeactivated
		}
		return FailAccountMismatch
	case acme.ConnectionErrorType, acme.DNSErrorType, acme.IncorrectResponseErrorType, acme.CaaErrorType, acme.RejectedIdentifierErrorType, acme.ServerInternalErrorType:
		if pd.Type == acme.ServerInternalErrorType {
			return FailUnreachable
		}
		return FailValidation
	}
	if pd.HTTPStatus >= 500 {
		return FailUnreachable
	}
	return FailRefused
}

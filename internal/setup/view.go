// Package setup builds every value a user is given to set a device up (P3
// sections 8.1 and 8.2): hostnames, the DoH URL, the legacy addresses, DNS
// Stamps, the client label rules, and the strict-mode artifacts of each client.
//
// It is pure: values in, text out. No database, clock or route. The Resolvers
// page, the share view, the wizard and the Apple profile builder all read the
// ResolverView that View returns, so the primary-first order and the strict
// settings of SC 8a.8 are decided in one place and a value that is not in the
// view cannot reach a user.
//
// Errors never hold an input value: the DoH token is a secret.
package setup

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"

	"github.com/Kup1ng/CtrlZ-Shared/identity"
	"github.com/Kup1ng/CtrlZ-Shared/names"
)

// ErrInput is wrapped by every error that blames a value the caller read from
// the database or a request: a malformed resolver_id, token, client or zone.
// The caller treats it as an internal error; the inputs were validated when
// they were written.
var ErrInput = errors.New("setup: invalid input")

// ErrNotReady is returned by a generator given a view that is not Ready.
var ErrNotReady = errors.New("setup: resolver view is not ready")

func bad(what string) error { return fmt.Errorf("%w: %s", ErrInput, what) }

// Protocol is one of the five protocols of D24 and D51, and no other.
type Protocol string

const (
	PlainDNS Protocol = "plain"
	DoH      Protocol = "doh"
	DoH3     Protocol = "doh3"
	DoT      Protocol = "dot"
	DoQ      Protocol = "doq"
)

// Protocols is the one list behind ResolverView, the Resolvers page and the
// wizard (check E8), in display order. DNSCrypt is not served and has no entry.
// It builds a fresh slice per call, so no caller can change what the others
// see and no package-level state exists.
func Protocols() []Protocol { return []Protocol{PlainDNS, DoH, DoH3, DoT, DoQ} }

// Reason says why a view is not ready (P3 8.1). A not-ready view generates
// nothing; the routes that generate answer 409 setup_unavailable.
type Reason string

const (
	ReasonZoneMissing Reason = "zone_missing"
	ReasonPairMissing Reason = "pair_missing"
)

// maxHostLen is the longest hostname DNS allows in presentation form.
const maxHostLen = 253

// Input is what View reads. The caller (the Resolver route) opens DoHToken from
// doh_token_ct and fills Zone and the pair from the database.
type Input struct {
	ResolverID string
	// DoHToken is the opened token, a secret.
	DoHToken string
	// Client is the client label, or empty for traffic with no client.
	Client string
	// Zone is domain_settings.dns_zone ("dns.<domain>", SC 3.1) or empty while the
	// admin has not set a domain.
	Zone string
	// Primary and Fallback are the pair's dns_advertised_ip values, from
	// endpoint_pair_ips(); the zero Addr when there is no pair.
	Primary, Fallback netip.Addr
	// ZoneCAPEM is the certificate of the active private zone CA (PEM), or empty when the hub has issued none or it is for another zone.
	ZoneCAPEM string
	// PrevZone is the other zone that CA permits, during a domain transition. It is empty otherwise.
	PrevZone string
}

// Format keeps the DoH token out of every way of formatting an Input. It is reached when the Input itself is printed, and
// not when it is an unexported field of another value.
func (Input) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("setup.Input{redacted}")) }

// LogValue is Format for slog, whose JSON handler marshals a struct and does not format it.
func (Input) LogValue() slog.Value { return slog.StringValue("setup.Input{redacted}") }

// MarshalJSON keeps the token out of an encoded Input. Nothing sends an Input anywhere.
func (Input) MarshalJSON() ([]byte, error) { return []byte(`"setup.Input{redacted}"`), nil }

// Legacy holds the Plain DNS addresses, primary first (SC 8a.8).
type Legacy struct {
	DNS1 netip.Addr `json:"dns1"`
	DNS2 netip.Addr `json:"dns2"`
}

// AddressStamp is a stamp that names one node's address, so an app that takes a
// list of stamps connects with no plaintext lookup.
type AddressStamp struct {
	IP    netip.Addr `json:"ip"`
	Stamp string     `json:"stamp"`
}

// ProtocolStamps is the stamps of one protocol: the hostname stamp first, then
// the two address stamps, primary first (SC 8a.8).
type ProtocolStamps struct {
	HostnameStamp string         `json:"hostname_stamp"`
	AddressStamps []AddressStamp `json:"address_stamps"`
}

// Stamps holds the three protocols that have a stamp. DoH3 has none of its own
// (D51) and Plain DNS needs none.
type Stamps struct {
	DoH ProtocolStamps `json:"doh"`
	DoT ProtocolStamps `json:"dot"`
	DoQ ProtocolStamps `json:"doq"`
}

// The stamps of DoH carry the DoH token in their base64, so none of the three stamp types prints under a verb or through slog. They
// still encode to JSON, as ResolverView does, because they are part of the answer of its route.

// Format implements fmt.Formatter for every verb.
func (AddressStamp) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("setup.AddressStamp{redacted}"))
}

// LogValue is Format for slog.
func (AddressStamp) LogValue() slog.Value { return slog.StringValue("setup.AddressStamp{redacted}") }

// Format implements fmt.Formatter for every verb.
func (ProtocolStamps) Format(f fmt.State, _ rune) {
	_, _ = f.Write([]byte("setup.ProtocolStamps{redacted}"))
}

// LogValue is Format for slog.
func (ProtocolStamps) LogValue() slog.Value {
	return slog.StringValue("setup.ProtocolStamps{redacted}")
}

// Format implements fmt.Formatter for every verb.
func (Stamps) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte("setup.Stamps{redacted}")) }

// LogValue is Format for slog.
func (Stamps) LogValue() slog.Value { return slog.StringValue("setup.Stamps{redacted}") }

// ResolverView is the P3 9.3 schema. DoHURL and the DoH stamps carry the DoH
// token, so a view is a secret: no format verb and no slog handler prints it. encoding/json does, on purpose, because the
// view is what a route answers with.
type ResolverView struct {
	// ZoneCAPEM and PrevZone go into the setup code of the Linux script and nowhere else (p6-ops 9.9). They are json:"-" so the API's view and
	// the share view (a page without a session) do not change. They hold public values, and Ready does not depend on them.
	ZoneCAPEM string `json:"-"`
	PrevZone  string `json:"-"`

	Ready      bool         `json:"ready"`
	Reason     Reason       `json:"reason,omitempty"`
	ResolverID string       `json:"resolver_id"`
	Client     string       `json:"client,omitempty"`
	Host       string       `json:"host,omitempty"`
	DoHURL     string       `json:"doh_url,omitempty"`
	Legacy     *Legacy      `json:"legacy,omitempty"`
	Bootstrap  []netip.Addr `json:"bootstrap,omitempty"`
	Stamps     *Stamps      `json:"stamps,omitempty"`
	Protocols  []Protocol   `json:"protocols"`
	// PrivateRoot is set by the routes that show the view, not by View: it says that an Apple profile made now installs the private zone CA as
	// a root on the device (p3 7.3), which a person is told before the profile exists.
	PrivateRoot bool `json:"private_root,omitempty"`
}

// String keeps the DoH token out of a log line or an error that formats a view
// by accident.
func (ResolverView) String() string { return "setup.ResolverView{redacted}" }

// GoString is String for %#v.
func (ResolverView) GoString() string { return "setup.ResolverView{redacted}" }

// Format covers the verbs String is not asked for: %d and the other number verbs print the fields of a struct one by one.
func (v ResolverView) Format(f fmt.State, _ rune) { _, _ = f.Write([]byte(v.String())) }

// LogValue keeps the view out of a slog JSON handler, which would marshal it with its token.
func (v ResolverView) LogValue() slog.Value { return slog.StringValue(v.String()) }

// View builds the view of one Endpoint and client. A missing zone or pair gives
// a view that is not Ready and holds nothing to generate from; a malformed
// value is ErrInput.
func View(in Input) (ResolverView, error) {
	if !identity.ValidResolverID(in.ResolverID) {
		return ResolverView{}, bad("resolver id")
	}
	if !identity.ValidDoHToken(in.DoHToken) {
		return ResolverView{}, bad("DoH token")
	}
	if in.Client != "" && !identity.ValidClient(in.Client) {
		return ResolverView{}, bad("client label")
	}
	v := ResolverView{ResolverID: in.ResolverID, Client: in.Client, Protocols: Protocols()}
	switch {
	case in.Zone == "":
		v.Reason = ReasonZoneMissing
		return v, nil
	case !pairReady(in.Primary, in.Fallback):
		v.Reason = ReasonPairMissing
		return v, nil
	}
	zone, err := names.ParseUser(in.Zone)
	// The zone is "dns.<domain>" (SC 3.1); the Apple builder holds hosts to that shape too.
	if err != nil || zone.String() != in.Zone || !strings.HasPrefix(in.Zone, "dns.") {
		// The zone is stored in its canonical form (P4), so anything else is a
		// stored value that went wrong, not a reason to be not-ready.
		return ResolverView{}, bad("zone")
	}
	if in.Primary == in.Fallback {
		return ResolverView{}, bad("pair addresses")
	}

	host := in.ResolverID
	if in.Client != "" {
		host += "-" + in.Client
	}
	host += "." + in.Zone
	if len(host) > maxHostLen {
		return ResolverView{}, bad("host length")
	}
	// A view is only worth giving if the grammar of the node reads it back to
	// the same Endpoint and client (SC 3.2).
	got := identity.ParseHost(host, []names.Name{zone})
	if got.Kind != identity.HostResolver || got.RID != in.ResolverID || got.Client != in.Client {
		return ResolverView{}, bad("host does not parse back")
	}

	v.Host = host
	v.DoHURL = "https://" + host + "/" + in.DoHToken
	v.Legacy = &Legacy{DNS1: in.Primary, DNS2: in.Fallback}
	v.Bootstrap = []netip.Addr{in.Primary, in.Fallback}
	st, err := buildStamps(host, "/"+in.DoHToken, in.Primary, in.Fallback)
	if err != nil {
		return ResolverView{}, err
	}
	v.Stamps = st
	v.ZoneCAPEM, v.PrevZone = in.ZoneCAPEM, in.PrevZone
	v.Ready = true
	return v, nil
}

// pairReady reports whether both advertised addresses are usable as a server
// address. They come from inet columns, so an IPv4-mapped or zoned form means
// a stored value that went wrong, and the view calls the pair missing rather
// than hand it to a device.
func pairReady(a, b netip.Addr) bool { return usable(a) && usable(b) }

func usable(a netip.Addr) bool {
	return a.IsValid() && !a.Is4In6() && a.Zone() == "" && !a.IsUnspecified() && !a.IsMulticast() && !a.IsLoopback() && !a.IsLinkLocalUnicast()
}

// Values is what the Resolvers page shows for one protocol, in the order it
// shows it: both addresses for Plain DNS, the URL for DoH and DoH3 (the same
// URL, labelled HTTP/3 by the page), and the hostname for DoT and DoQ. A view
// that is not Ready or an unknown protocol gives nil.
func (v ResolverView) Values(p Protocol) []string {
	if !v.Ready {
		return nil
	}
	switch p {
	case PlainDNS:
		return []string{v.Legacy.DNS1.String(), v.Legacy.DNS2.String()}
	case DoH, DoH3:
		return []string{v.DoHURL}
	case DoT, DoQ:
		return []string{v.Host}
	}
	return nil
}

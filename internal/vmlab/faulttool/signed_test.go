package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/miekg/dns"
)

// signedAsk asks with the DO bit, as a validating resolver does.
func signedAsk(a *authority, name string, t uint16) *dns.Msg {
	q := new(dns.Msg)
	q.SetQuestion(name, t)
	q.SetEdns0(1232, true)
	return a.reply(q)
}

// The anchors printed before the authority starts are of the keys it signs with, and every signed answer verifies under the
// anchored key. Mutations caught: a key made anew at each start, a signature over another name or type, a signed zone whose
// parent is NXDOMAIN (a minimising resolver would stop there).
func TestSignedNamesVerifyUnderTheirAnchors(t *testing.T) {
	const names = "example.com,ietf.org"
	var out, errOut bytes.Buffer
	if code := run(context.Background(), []string{"anchors", "--signed", names}, strings.NewReader(""), &out, &errOut); code != 0 {
		t.Fatalf("code %d, %q", code, errOut.String())
	}
	anchors := map[string]*dns.DS{}
	for _, line := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		rr, err := dns.NewRR(line)
		if err != nil {
			t.Fatalf("%q: %v", line, err)
		}
		anchors[rr.Header().Name] = rr.(*dns.DS)
	}
	a := testAuthority(t)
	var err error
	if a.signed, err = signedZones(names); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"example.com.", "ietf.org."} {
		ds := anchors[name]
		if ds == nil {
			t.Fatalf("no anchor of %s in %q", name, out.String())
		}
		keys := signedAsk(a, name, dns.TypeDNSKEY)
		if len(keys.Answer) != 2 {
			t.Fatalf("%s DNSKEY: %v", name, keys)
		}
		key := keys.Answer[0].(*dns.DNSKEY)
		if got := key.ToDS(dns.SHA256); got.Digest != ds.Digest || got.KeyTag != ds.KeyTag {
			t.Fatalf("%s: the served key is not the anchored one", name)
		}
		for _, qt := range []uint16{dns.TypeDNSKEY, dns.TypeA, dns.TypeSOA} {
			r := signedAsk(a, name, qt)
			if len(r.Answer) != 2 || r.Rcode != dns.RcodeSuccess {
				t.Fatalf("%s %s: %v", name, dns.TypeToString[qt], r)
			}
			if err := r.Answer[1].(*dns.RRSIG).Verify(key, r.Answer[:1]); err != nil {
				t.Errorf("%s %s: %v", name, dns.TypeToString[qt], err)
			}
		}
		// A resolver that mixes the case of its question gets it back and still verifies.
		mixed := signedAsk(a, strings.ToUpper(name[:3])+name[3:], dns.TypeA)
		if err := mixed.Answer[1].(*dns.RRSIG).Verify(key, mixed.Answer[:1]); err != nil {
			t.Errorf("%s in mixed case: %v", name, err)
		}
	}
	if r := ask(a, "example.com.", dns.TypeA); len(r.Answer) != 1 {
		t.Errorf("without DO the signature is not sent: %v", r)
	}
	for _, name := range []string{"com.", "org."} {
		if r := ask(a, name, dns.TypeNS); r.Rcode != dns.RcodeSuccess {
			t.Errorf("%s is on the way to a signed name and answered %s", name, dns.RcodeToString[r.Rcode])
		}
	}
	if r := ask(a, "x1234.com.", dns.TypeA); r.Rcode != dns.RcodeNameError {
		t.Errorf("a name that is not there answered %s", dns.RcodeToString[r.Rcode])
	}
}

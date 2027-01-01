package lint_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
)

// check_ca of scripts/client/ctrlz-linux.sh decides which CA the DNS client of a machine trusts, and the author of the certificate
// may be a stranger (CLIENT-SCRIPT-1). The first version parsed what `openssl x509 -ext` prints: openssl writes the value
// of a string there as it is, line feeds included, so a CA whose one constraint was an excluded e-mail address spelt the
// whole expected answer and could sign for any web site. The script now reads the DER of the certificate itself. The
// certificates here are the hub's own (hubpki.IssueZoneCA) taken apart, with one piece changed, so each case is one
// thing away from a certificate that is accepted. Their signatures do not verify afterwards, and nothing reads them.

// What the refusals say. A case names its message so that it is the check it is about that refuses it.
const (
	clSaysForm     = "ca_pem is not a certificate of version 3 in strict DER with nothing after it"
	clSaysCritical = "no critical name constraints"
	clSaysNC       = "does not permit exactly the zone of this setup code"
	clSaysBC       = "not a CA with pathlen 0"
	clSaysEKU      = "not limited to TLS servers"
	clSaysKU       = "a key usage our CA does not have"
	clSaysOther    = "an extension our CA does not have"
	clSaysTwice    = "holds an extension twice"
)

// clLength is the length of a DER element in its shortest form.
func clLength(n int) []byte {
	switch {
	case n < 0x80:
		return []byte{byte(n)}
	case n < 0x100:
		return []byte{0x81, byte(n)}
	}
	return []byte{0x82, byte(n >> 8), byte(n)}
}

// clDER is one DER element: the tag, the length and the parts of the content.
func clDER(tag byte, parts ...[]byte) []byte {
	content := bytes.Join(parts, nil)
	return slices.Concat([]byte{tag}, clLength(len(content)), content)
}

// clContent is what an element holds, and clWith the same element with the length written in the given bytes.
func clContent(t *testing.T, element []byte) []byte {
	t.Helper()
	var v asn1.RawValue
	if rest, err := asn1.Unmarshal(element, &v); err != nil || len(rest) != 0 {
		t.Fatalf("not one element: %v", err)
	}
	return v.Bytes
}

func clWith(t *testing.T, element []byte, length ...byte) []byte {
	t.Helper()
	return slices.Concat(element[:1], length, clContent(t, element))
}

// clExt is one extension of the OID 2.5.29.<arc>, and clExtOf one of any OID given as its DER.
func clExtOf(oid []byte, critical bool, value []byte) []byte {
	var crit []byte
	if critical {
		crit = []byte{0x01, 0x01, 0xff}
	}
	return clDER(0x30, oid, crit, clDER(0x04, value))
}

func clExt(arc byte, critical bool, value []byte) []byte {
	return clExtOf([]byte{0x06, 0x03, 0x55, 0x1d, arc}, critical, value)
}

const (
	clOIDKeyUsage  = 0x0f
	clOIDAltName   = 0x11
	clOIDBasic     = 0x13
	clOIDNameCons  = 0x1e
	clOIDExtKeyUse = 0x25
)

// The context tags of a general name (RFC 5280 4.2.1.6).
const (
	clOtherName = 0xa0
	clEmail     = 0x81
	clDNS       = 0x82
	clDirectory = 0xa4
	clURI       = 0x86
	clIP        = 0x87
)

func clSubtree(tag byte, value string) []byte { return clDER(0x30, clDER(tag, []byte(value))) }

// clNC is a name constraints extension, critical unless a test says otherwise, of the two lists of subtrees.
func clNC(permitted, excluded [][]byte) []byte {
	return clExt(clOIDNameCons, true, clNCValue(permitted, excluded))
}

func clNCValue(permitted, excluded [][]byte) []byte {
	var p, e []byte
	if len(permitted) > 0 {
		p = clDER(0xa0, permitted...)
	}
	if len(excluded) > 0 {
		e = clDER(0xa1, excluded...)
	}
	return clDER(0x30, p, e)
}

// The subtrees the hub writes for the zone of the tests.
func clHubPermitted() [][]byte {
	return [][]byte{clSubtree(clDNS, clZone), clSubtree(clDNS, "."+clZone)}
}

func clHubExcluded() [][]byte {
	return [][]byte{
		clSubtree(clIP, string(make([]byte, 8))), clSubtree(clIP, string(make([]byte, 32))),
		clSubtree(clEmail, ""), clSubtree(clURI, ""),
	}
}

// clName is a subject or issuer name of one common name, of the given ASN.1 string type.
func clName(tag byte, value []byte) []byte {
	return clDER(0x30, clDER(0x31, clDER(0x30, []byte{0x06, 0x03, 0x55, 0x04, 0x03}, clDER(tag, value))))
}

// clHubCA is the certificate the hub issues, taken apart.
type clHubCA struct {
	der []byte
	// head is the version, serial number, signature algorithm, issuer, validity, subject and public key of the
	// certificate; tail its signature algorithm and signature.
	head, tail           [][]byte
	ku, eku, bc, ski, nc []byte
}

func clElements(t *testing.T, der []byte) [][]byte {
	t.Helper()
	var raw []asn1.RawValue
	if rest, err := asn1.Unmarshal(der, &raw); err != nil || len(rest) != 0 {
		t.Fatalf("not a sequence: %v", err)
	}
	out := make([][]byte, len(raw))
	for i, r := range raw {
		out[i] = r.FullBytes
	}
	return out
}

func clIssue(t *testing.T, key *ecdsa.PrivateKey, at time.Time, zones ...string) []byte {
	t.Helper()
	ca, err := hubpki.IssueZoneCA(key, zones, at)
	if err != nil {
		t.Fatalf("the hub's CA of %v: %v", zones, err)
	}
	return ca.CertDER()
}

func clKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func clParts(t *testing.T) clHubCA {
	t.Helper()
	c := clHubCA{der: clIssue(t, clKey(t), time.Now(), clZone)}
	cert := clElements(t, c.der)
	tbs := clElements(t, cert[0])
	if len(cert) != 3 || len(tbs) != 8 {
		t.Fatalf("the hub's certificate has %d and %d elements", len(cert), len(tbs))
	}
	c.head, c.tail = tbs[:7], cert[1:]
	for _, raw := range clElements(t, clContent(t, tbs[7])) {
		var x pkix.Extension
		if _, err := asn1.Unmarshal(raw, &x); err != nil {
			t.Fatal(err)
		}
		switch x.Id[len(x.Id)-1] {
		case 15:
			c.ku = raw
		case 37:
			c.eku = raw
		case 19:
			c.bc = raw
		case 14:
			c.ski = raw
		case 30:
			c.nc = raw
		default:
			t.Fatalf("the hub writes an extension these tests do not know: %v", x.Id)
		}
	}
	// The helpers above write the hub's own bytes, so a case below differs from an accepted certificate in what it says.
	if want := clNC(clHubPermitted(), clHubExcluded()); !bytes.Equal(c.nc, want) {
		t.Fatalf("the hub's name constraints are\n%x\nand the helpers write\n%x", c.nc, want)
	}
	if !bytes.Equal(c.cert(c.all()...), c.der) {
		t.Fatal("the certificate does not come together as the hub's own")
	}
	return c
}

func (c clHubCA) all() [][]byte { return [][]byte{c.ku, c.eku, c.bc, c.ski, c.nc} }

// exts is the hub's list of extensions with one of them replaced.
func (c clHubCA) exts(old, new []byte) [][]byte {
	out := c.all()
	for i := range out {
		if bytes.Equal(out[i], old) {
			out[i] = new
		}
	}
	return out
}

func (c clHubCA) tbs(head [][]byte, exts ...[]byte) []byte {
	return clDER(0x30, slices.Concat(head, [][]byte{clDER(0xa3, clDER(0x30, exts...))})...)
}

func (c clHubCA) sign(tbs []byte) []byte { return clDER(0x30, tbs, c.tail[0], c.tail[1]) }

func (c clHubCA) cert(exts ...[]byte) []byte { return c.sign(c.tbs(c.head, exts...)) }

// withHead is the hub's certificate with element i of the head replaced.
func (c clHubCA) withHead(i int, element []byte, exts ...[]byte) []byte {
	head := slices.Clone(c.head)
	head[i] = element
	return c.sign(c.tbs(head, exts...))
}

func clPEM(der []byte) string {
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// clPrinted is what `openssl x509 -ext` prints for the constraints of the hub's CA, spelt by one value with the given
// line end.
func clPrinted(eol string) string {
	return strings.Join([]string{
		"", "Permitted:", "  DNS:" + clZone, "  DNS:." + clZone, "Excluded:", "  IP:0.0.0.0/0.0.0.0",
		"  IP:0:0:0:0:0:0:0:0/0:0:0:0:0:0:0:0", "  email:", "  URI:",
	}, eol)
}

type clBadCA struct {
	der  []byte
	want string
}

// clRefused runs an install with --trust-ca for each certificate: it is refused with its message, and nothing is written.
func clRefused(t *testing.T, cases map[string]clBadCA) {
	t.Helper()
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			before := b.files()
			out, rc := b.run(clCode(clCAJSON(t, "", clPEM(c.der))), "install", "--trust-ca")
			if rc == 0 || !strings.Contains(out, c.want) {
				t.Fatalf("exit %d, want a refusal saying %q:\n%s", rc, c.want, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("a refused CA left %v", after)
			}
			if calls := b.calls(); strings.Contains(calls, "update-ca-certificates") {
				t.Errorf("the store was touched:\n%s", calls)
			}
		})
	}
}

// Each of these is accepted by a script that decides from a printed form of the certificate (x509 -ext, x509 -text,
// asn1parse) or by one that looks for the expected bytes anywhere in it.
func TestClientScriptJudgesTheCAByItsBytesNotByPrintedText(t *testing.T) {
	clNeedOpenSSL(t)
	c := clParts(t)
	excluded := func(tag byte, value string) clBadCA {
		return clBadCA{c.cert(c.exts(c.nc, clNC(nil, [][]byte{clSubtree(tag, value)}))...), clSaysNC}
	}
	// The one real constraint excludes nothing a web server has; the printed lines say the zone alone is permitted.
	cases := map[string]clBadCA{
		"LF in an excluded e-mail":      excluded(clEmail, clPrinted("\n")),
		"CR LF in an excluded e-mail":   excluded(clEmail, clPrinted("\r\n")),
		"CR in an excluded e-mail":      excluded(clEmail, clPrinted("\r")),
		"LF in an excluded URI":         excluded(clURI, clPrinted("\n")),
		"CR in an excluded URI":         excluded(clURI, clPrinted("\r")),
		"LF in an excluded DNS name":    excluded(clDNS, "x"+clPrinted("\n")),
		"LF in a permitted DNS name":    {c.cert(c.exts(c.nc, clNC([][]byte{clSubtree(clDNS, "com"+clPrinted("\n"))}, nil))...), clSaysNC},
		"CR LF in a permitted DNS name": {c.cert(c.exts(c.nc, clNC([][]byte{clSubtree(clDNS, "com"+clPrinted("\r\n"))}, nil))...), clSaysNC},
	}
	// A value can spell a section header too. The real basicConstraints here has no pathlen and there is no extended key
	// usage; both are spelt inside the constraint.
	fake := "\nX509v3 Basic Constraints: critical\n    CA:TRUE, pathlen:0\nX509v3 Extended Key Usage:\n    TLS Web Server Authentication" +
		"\nX509v3 Name Constraints: critical" + clPrinted("\n")
	caTrue := clExt(clOIDBasic, true, clDER(0x30, []byte{0x01, 0x01, 0xff}))
	cases["fake headers of all three extensions"] = clBadCA{c.cert(c.ku, caTrue, c.ski,
		clNC(nil, [][]byte{clSubtree(clEmail, fake)})), clSaysBC}

	// The same words in the subject and the issuer, and no name constraints at all.
	name := clName(0x0c, []byte("x\nX509v3 Name Constraints: critical"+clPrinted("\n")))
	head := slices.Clone(c.head)
	head[3], head[5] = name, name
	cases["the lines in the subject and issuer names"] = clBadCA{c.sign(c.tbs(head, c.ku, c.eku, c.bc, c.ski)), clSaysCritical}
	// The very bytes of the hub's extension, inside a name (T61String takes any byte) and inside the key identifier.
	head = slices.Clone(c.head)
	head[3], head[5] = clName(0x14, c.nc), clName(0x14, c.nc)
	cases["the expected bytes inside the names and the key identifier"] = clBadCA{c.sign(c.tbs(head, c.ku, c.eku, c.bc,
		clExt(0x0e, false, clDER(0x04, c.nc)))), clSaysCritical}
	clRefused(t, cases)
}

func TestClientScriptRefusesACAThatIsNotExactlyAsTheHubWritesIt(t *testing.T) {
	clNeedOpenSSL(t)
	c := clParts(t)
	nc := func(permitted, excluded [][]byte) clBadCA {
		return clBadCA{c.cert(c.exts(c.nc, clNC(permitted, excluded))...), clSaysNC}
	}
	one := func(old, new []byte, want string) clBadCA { return clBadCA{c.cert(c.exts(old, new)...), want} }
	and := func(more []byte, want string) clBadCA { return clBadCA{c.cert(append(c.all(), more)...), want} }
	wide := clNC(nil, [][]byte{clSubtree(clDNS, "example.net")})
	ncValue := clNCValue(clHubPermitted(), clHubExcluded())
	serverAuth := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01}
	codeSigning := []byte{0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x03}
	private := []byte{0x06, 0x03, 0x2a, 0x03, 0x04}
	clRefused(t, map[string]clBadCA{
		// Mutations: a comparison by prefix or by "contains", or one that looks at DNS names alone.
		"a permitted DNS name more":     nc(append(clHubPermitted(), clSubtree(clDNS, "com")), clHubExcluded()),
		"a permitted IP range":          nc(append(clHubPermitted(), clSubtree(clIP, "\x0a\x00\x00\x00\xff\x00\x00\x00")), clHubExcluded()),
		"a permitted directory name":    nc(append(clHubPermitted(), clDER(0x30, clDER(clDirectory, clName(0x0c, []byte("x"))))), clHubExcluded()),
		"a permitted otherName":         nc(append(clHubPermitted(), clDER(0x30, clDER(clOtherName, private))), clHubExcluded()),
		"a permitted e-mail name":       nc(append(clHubPermitted(), clSubtree(clEmail, "example.com")), clHubExcluded()),
		"an exclusion more":             nc(clHubPermitted(), append(clHubExcluded(), clSubtree(clDNS, "example.com"))),
		"bytes after the constraints":   one(c.nc, clExt(clOIDNameCons, true, append(slices.Clone(ncValue), 0x05, 0x00)), clSaysNC),
		"a third list":                  one(c.nc, clExt(clOIDNameCons, true, clDER(0x30, clContent(t, ncValue), clDER(0xa2))), clSaysNC),
		"constraints not critical":      one(c.nc, clExt(clOIDNameCons, false, ncValue), clSaysCritical),
		"keyUsage with more":            one(c.ku, clExt(clOIDKeyUsage, true, []byte{0x03, 0x02, 0x02, 0x84}), clSaysKU),
		"keyUsage not critical":         one(c.ku, clExt(clOIDKeyUsage, false, []byte{0x03, 0x02, 0x02, 0x04}), clSaysKU),
		"a second purpose":              one(c.eku, clExt(clOIDExtKeyUse, false, clDER(0x30, serverAuth, codeSigning)), clSaysEKU),
		"basicConstraints not critical": one(c.bc, clExt(clOIDBasic, false, []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00}), clSaysBC),
		// Mutations: take the first, or the last, of two extensions of one kind, or look only for one that fits.
		"two name constraints, both the hub's": and(c.nc, clSaysTwice),
		"the hub's constraints, then wider":    and(wide, clSaysTwice),
		"wider constraints, then the hub's":    {c.cert(wide, c.ku, c.eku, c.bc, c.ski, c.nc), clSaysNC},
		"two basicConstraints":                 and(c.bc, clSaysTwice),
		"two extended key usages":              and(c.eku, clSaysTwice),
		"two key usages":                       and(c.ku, clSaysTwice),
		// Mutation: an extension the script does not look for is passed over.
		"an unknown critical extension":     and(clExtOf(private, true, []byte{0x05, 0x00}), clSaysOther),
		"an unknown extension not critical": and(clExtOf(private, false, []byte{0x05, 0x00}), clSaysOther),
		"a subject alternative name":        and(clExt(clOIDAltName, false, clDER(0x30, clDER(clDNS, []byte("example.com")))), clSaysOther),
		"a critical key identifier":         one(c.ski, clExt(0x0e, true, clContent(t, clElements(t, c.ski)[1])), clSaysOther),
	})
}

// T367-S1-1: a tool that lists certificates writes the subject above each one as it is (`trust extract --comment`), so a
// name with a line end and a PEM block in it put a second CA, with no constraint at all, into that list. Only the hub's one
// name passes: one common name, a PrintableString, "Ctrl Z zone CA " and 12 hex digits, the issuer equal to the subject.
// Mutations: the names not read; only one of the two read; a comparison of the start of the name.
func TestClientScriptRefusesACAUnderAnotherName(t *testing.T) {
	clNeedOpenSSL(t)
	c := clParts(t)
	var seq pkix.RDNSequence
	if _, err := asn1.Unmarshal(c.head[5], &seq); err != nil || len(seq) != 1 || len(seq[0]) != 1 {
		t.Fatalf("the hub's subject: %v, %v", seq, err)
	}
	cn, _ := seq[0][0].Value.(string)
	hubName := clName(0x13, []byte(cn))
	if !bytes.Equal(hubName, c.head[5]) || !bytes.Equal(hubName, c.head[3]) {
		t.Fatalf("the hub's names are %x and %x, the helpers write %x", c.head[3], c.head[5], hubName)
	}
	at := func(issuer, subject []byte) clBadCA {
		head := slices.Clone(c.head)
		head[3], head[5] = issuer, subject
		return clBadCA{c.sign(c.tbs(head, c.all()...)), "another issuer or subject"}
	}
	both := func(name []byte) clBadCA { return at(name, name) }
	named := func(value string) clBadCA { return both(clName(0x13, []byte(value))) }
	block := "-----BEGIN CERTIFICATE-----" + "\nAAAA\n-----END CERTIFICATE-----"
	rdn := clContent(t, hubName)
	attr := clContent(t, rdn)
	other := clName(0x13, []byte(cn[:len(cn)-1]+"g"))
	clRefused(t, map[string]clBadCA{
		"LF and a PEM block in the name": named(cn + "\n" + block),
		"CR and a PEM block in the name": named(cn + "\r" + block),
		"a second RDN":                   both(clDER(0x30, rdn, rdn)),
		"a second attribute":             both(clDER(0x30, clDER(0x31, attr, attr))),
		"a UTF8String":                   both(clName(0x0c, []byte(cn))),
		"an organisation":                both(clDER(0x30, clDER(0x31, clDER(0x30, []byte{0x06, 0x03, 0x55, 0x04, 0x0a}, clDER(0x13, []byte(cn)))))),
		"the name of a public root":      named("ISRG Root X1"),
		"a letter past f":                both(other),
		"an upper-case digit":            named(cn[:len(cn)-1] + "A"),
		"one digit more":                 named(cn + "0"),
		"one digit less":                 named(cn[:len(cn)-1]),
		"another start":                  named("Ctrl Z zone ca " + cn[len(cn)-12:]),
		"an issuer of another name":      at(other, hubName),
		"an issuer of another zone CA":   at(clName(0x13, []byte("Ctrl Z zone CA 000000000000")), hubName),
		"a subject of another name":      at(hubName, other),
		"no name":                        both(clDER(0x30)),
	})
}

// Mutations: a walk that takes a length in any form, that stops at the elements it wants, or that does not require every
// container to be filled exactly. A library that reads more loosely than the script may see another certificate.
func TestClientScriptRefusesACAThatIsNotStrictDER(t *testing.T) {
	clNeedOpenSSL(t)
	c := clParts(t)
	form := func(der []byte) clBadCA { return clBadCA{der, clSaysForm} }
	null := []byte{0x05, 0x00}
	short := func(element []byte) int {
		n := len(clContent(t, element))
		if n >= 0x80 {
			t.Fatalf("the element of this case has %d bytes of content", n)
		}
		return n
	}
	tbs := c.tbs(c.head, c.all()...)
	list := clDER(0xa3, clDER(0x30, c.all()...))
	bcValue := []byte{0x30, 0x06, 0x01, 0x01, 0xff, 0x02, 0x01, 0x00}
	bcOID := []byte{0x06, 0x03, 0x55, 0x1d, clOIDBasic}
	crit := func(b byte) []byte { return clDER(0x30, bcOID, []byte{0x01, 0x01, b}, clDER(0x04, bcValue)) }
	clRefused(t, map[string]clBadCA{
		"a byte after the certificate":          form(append(slices.Clone(c.der), 0)),
		"a certificate after the certificate":   form(slices.Concat(c.der, c.der)),
		"an element after the signature":        form(clDER(0x30, tbs, c.tail[0], c.tail[1], null)),
		"an element after the extensions":       form(c.sign(clDER(0x30, slices.Concat(c.head, [][]byte{list, null})...))),
		"an element after the extension list":   form(c.sign(clDER(0x30, slices.Concat(c.head, [][]byte{clDER(0xa3, clDER(0x30, c.all()...), null)})...))),
		"a unique identifier":                   form(c.sign(clDER(0x30, slices.Concat(c.head, [][]byte{{0x81, 0x02, 0x00, 0x01}, list})...))),
		"an element after an extension's value": form(c.cert(c.exts(c.bc, clDER(0x30, bcOID, []byte{0x01, 0x01, 0xff}, clDER(0x04, bcValue), null))...)),
		"a length of one byte written in two":   form(c.cert(c.exts(c.bc, clWith(t, c.bc, 0x81, byte(short(c.bc))))...)),
		"a length of one byte written in three": form(c.cert(c.exts(c.bc, clWith(t, c.bc, 0x82, 0x00, byte(short(c.bc))))...)),
		"a long form length of the version":     form(c.withHead(0, []byte{0xa0, 0x81, 0x03, 0x02, 0x01, 0x02}, c.all()...)),
		"a leading zero in the outer length":    form(slices.Concat([]byte{0x30, 0x83, 0x00}, c.der[2:])),
		"an indefinite length":                  form(c.cert(c.exts(c.bc, slices.Concat([]byte{0x30, 0x80}, clContent(t, c.bc), []byte{0, 0}))...)),
		"true written as 01":                    form(c.cert(c.exts(c.bc, crit(0x01))...)),
		"false written out":                     form(c.cert(c.exts(c.bc, crit(0x00))...)),
		"version 1":                             form(c.withHead(0, []byte{0xa0, 0x03, 0x02, 0x01, 0x00}, c.all()...)),
		"no version":                            form(c.sign(c.tbs(c.head[1:], c.all()...))),
		"a length past the end":                 form(c.der[:len(c.der)-1]),
		"no extensions":                         form(c.sign(clDER(0x30, c.head...))),
	})
}

// The certificates the hub issues are accepted (O12-r1-1: with all four exclusions and serverAuth only), and the file that
// the client reads is written from the bytes that were judged,
// so it is the certificate and nothing else however the code laid it out.
func TestClientScriptAcceptsTheCAOurHubWrites(t *testing.T) {
	clNeedOpenSSL(t)
	const dest = clCAFile
	const after, before = clPrev, "dns.a-example.ir" // zones that sort after and before clZone
	long := "dns." + strings.Repeat("a", 60) + "." + strings.Repeat("b", 60) + ".ir"
	longPrev := "dns." + strings.Repeat("c", 60) + "." + strings.Repeat("d", 60) + ".ir"
	key, now := clKey(t), time.Now()
	c := clParts(t)
	prev := func(z string) string { return `,"prev_zone":"` + z + `"` }
	host := func(zone, json string) string {
		return strings.Replace(json, clHost, "abcdefghijklmnopqrstuvwxyz."+zone, 1)
	}
	for name, tc := range map[string]struct {
		der  []byte
		json func(pemText string) string
	}{
		"one zone":                          {clIssue(t, key, now, clZone), nil},
		"renewed over the same key":         {clIssue(t, key, now.Add(72*time.Hour), clZone), nil},
		"a previous zone that sorts after":  {clIssue(t, key, now, clZone, after), func(p string) string { return clCAJSON(t, prev(after), p) }},
		"a previous zone that sorts before": {clIssue(t, key, now, clZone, before), func(p string) string { return clCAJSON(t, prev(before), p) }},
		"a previous zone that is the zone":  {clIssue(t, key, now, clZone), func(p string) string { return clCAJSON(t, prev(clZone), p) }},
		// Lengths past 127 and past 255 take the longer forms.
		"a long zone":    {clIssue(t, key, now, long), func(p string) string { return host(long, clCAJSON(t, "", p)) }},
		"two long zones": {clIssue(t, key, now, long, longPrev), func(p string) string { return host(long, clCAJSON(t, prev(longPrev), p)) }},
		// The hub writes key usage and the key identifier; a CA without them permits nothing more.
		"no key usage":             {c.cert(c.eku, c.bc, c.ski, c.nc), nil},
		"no key identifier":        {c.cert(c.ku, c.eku, c.bc, c.nc), nil},
		"the extensions reordered": {c.cert(c.nc, c.ski, c.bc, c.eku, c.ku), nil},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			js := clCAJSON(t, "", clPEM(tc.der))
			if tc.json != nil {
				js = tc.json(clPEM(tc.der))
			}
			if out, rc := b.run(clCode(js), "install", "--trust-ca", "--dry-run"); rc != 0 {
				t.Fatalf("the hub's own CA (%d):\n%s", rc, out)
			}
		})
	}
	// The same certificate laid out as one line: the stored file is its canonical PEM.
	oneLine := "-----BEGIN CERTIFICATE-----\n" + base64.StdEncoding.EncodeToString(c.der) + "\n-----END CERTIFICATE-----\n"
	b := newClBox(t)
	if out, rc := b.run(clCode(clCAJSON(t, "", oneLine)), "install", "--trust-ca"); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	if got := b.read(dest); got != clPEM(c.der) {
		t.Errorf("the stored certificate is not the judged one in canonical form:\n%s", got)
	}
}

// Bytes one decoder takes and another leaves: what follows the padding of the base64 is judged with the rest, or the
// whole is refused. Mutation: what is judged is what openssl writes back from the PEM, which leaves out the rest.
func TestClientScriptRefusesBase64AfterThePadding(t *testing.T) {
	clNeedOpenSSL(t)
	c := clParts(t)
	// A certificate whose base64 ends in padding, and more base64 on a line after it.
	der := c.der
	for i := 0; len(der)%3 == 0 && i < 8; i++ {
		der = clParts(t).der
	}
	if len(der)%3 == 0 {
		t.Skip("no certificate with padding in eight tries")
	}
	body := base64.StdEncoding.EncodeToString(der) + "\n" + base64.StdEncoding.EncodeToString(clParts(t).der)
	b := newClBox(t)
	before := b.files()
	out, rc := b.run(clCode(clCAJSON(t, "", "-----BEGIN CERTIFICATE-----\n"+body+"\n-----END CERTIFICATE-----\n")), "install", "--trust-ca")
	if rc == 0 || !strings.Contains(out, "ca_pem is not a certificate") {
		t.Fatalf("exit %d, want a refusal:\n%s", rc, out)
	}
	if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
		t.Errorf("left %v", after)
	}
}

// A dead DoH client is not an install that holds: status ends 4 and names the unit, and the install's own check already
// refused one.
func TestClientScriptStatusNamesADoHClientThatDoesNotRun(t *testing.T) {
	b := newClBox(t)
	b.dohProxy()
	b.okDoH()
	if out, rc := b.run(clCode(clDoHJSON()), "install", "--doh"); rc != 0 {
		t.Fatalf("install %d\n%s", rc, out)
	}
	if out, rc := b.run("", "status"); rc != 0 {
		t.Fatalf("status with both clients running: %d\n%s", rc, out)
	}
	main, fallback := "ctrlz-doh.service is not active", "ctrlz-doh-fallback.service is not active"
	for name, c := range map[string]struct{ stopped, want []string }{
		"the client of the main node":     {[]string{"ctrlz-doh.service"}, []string{main}},
		"the client of the fallback node": {[]string{"ctrlz-doh-fallback.service"}, []string{fallback}},
		"both":                            {[]string{"ctrlz-doh.service", "ctrlz-doh-fallback.service"}, []string{main, fallback}},
	} {
		for _, u := range c.stopped {
			b.set("stopped-"+u, "")
		}
		out, rc := b.run("", "status")
		if rc != 4 {
			t.Errorf("%s: status %d, want 4:\n%s", name, rc, out)
		}
		for _, w := range []string{main, fallback} {
			if strings.Contains(out, w) != slices.Contains(c.want, w) {
				t.Errorf("%s: %q said: %v, want %v:\n%s", name, w, !slices.Contains(c.want, w), slices.Contains(c.want, w), out)
			}
		}
		for _, u := range c.stopped {
			b.unset("stopped-" + u)
		}
	}
}

// T367-C2-2: a bind of one path on another makes systemd insist on a mount namespace, so where it cannot make one (a
// container without nesting) systemd-resolved does not start with it at all. It is there for a resolved built with GnuTLS
// only, and left out where the program is seen to use OpenSSL and nothing else. Mutations: bind wherever the file of roots
// exists; leave the bind out where the program cannot be read, or names both libraries; look for the program in one of the
// two directories only.
func TestClientScriptBindsTheRootsOnlyWhereResolvedMayNotReadTheVariable(t *testing.T) {
	clNeedOpenSSL(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	code := clCode(clCAJSON(t, "", caPEM))
	const program, other = "usr/lib/systemd/systemd-resolved", "lib/systemd/systemd-resolved"
	for name, tc := range map[string]struct {
		at, body string
		bind     bool
	}{
		"OpenSSL":                         {program, "\x7fELF\x00libssl.so.3\x00libcrypto.so.3\x00", false},
		"OpenSSL, not merged into usr":    {other, "\x7fELF\x00libssl.so.1.1\x00", false},
		"GnuTLS":                          {program, "\x7fELF\x00libgnutls.so.30\x00", true},
		"GnuTLS beside a use of OpenSSL":  {program, "\x7fELF\x00libgnutls.so.30\x00libssl.so.3\x00", true},
		"a program that names neither":    {program, "\x7fELF\x00libsystemd-shared-249.so\x00", true},
		"no program at either of the two": {"usr/libexec/resolved", "libssl.so.3", true},
	} {
		t.Run(name, func(t *testing.T) {
			b := newClBox(t)
			for rel, body := range map[string]string{clGnuTLSRoots: "a root\n", tc.at: tc.body} {
				if err := os.MkdirAll(filepath.Dir(b.path(rel)), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(b.path(rel), []byte(body), 0o755); err != nil {
					t.Fatal(err)
				}
			}
			out, rc := b.run(code, "install", "--trust-ca", "--dry-run")
			if rc != 0 || !strings.Contains(out, "Environment=\"SSL_CERT_FILE=") {
				t.Fatalf("exit %d:\n%s", rc, out)
			}
			if got := strings.Contains(out, "\nBindReadOnlyPaths="); got != tc.bind {
				t.Errorf("BindReadOnlyPaths: %v, want %v:\n%s", got, tc.bind, out)
			}
		})
	}
}

// The drop-in of a GnuTLS resolved binds the client's file of roots over the system's, and systemd 249 makes that mount
// for the "+" ExecStartPre too (Ubuntu 22.04 kept a line added to the copy through a restart of systemd-resolved). The
// script then finds its own copy under the system's name and must read the system's file as process 1 sees it. A hard
// link stands for the bind, the same file under two names, and a file beside it for the view of process 1, which no test
// without privileges can make. Mutations: read the name as it is found; write the copy from itself when the view of
// process 1 cannot be read; take that view when it is the copy too.
func TestClientScriptReadsTheSystemsRootsFromOutsideTheBindOverThem(t *testing.T) {
	clNeedOpenSSL(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	const kept, removed, added = "# a root that stays\n", "# a root the distribution removes\n", "# a root the distribution adds\n"
	b := newClBox(t)
	system := b.path(clGnuTLSRoots)
	if err := os.MkdirAll(filepath.Dir(system), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(system, []byte(kept+removed), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, rc := b.run(clCode(clCAJSON(t, "", caPEM)), "install", "--trust-ca"); rc != 0 {
		t.Fatalf("exit %d\n%s", rc, out)
	}
	refresh := b.path("etc/ctrlz-ca/refresh-roots.sh")
	text := b.read("etc/ctrlz-ca/refresh-roots.sh")
	const outside = "/proc/1/root$f"
	if !strings.Contains(text, outside) {
		t.Fatalf("the script does not look outside the mounts of the unit:\n%s", text)
	}
	if err := os.WriteFile(refresh, []byte(strings.ReplaceAll(text, outside, "$f.outside")), 0o644); err != nil {
		t.Fatal(err)
	}
	// What the command of the unit sees: the system's name is the copy.
	bind := func() {
		t.Helper()
		_ = os.Remove(system)
		if err := os.Link(b.path(clCARoots), system); err != nil {
			t.Skipf("no hard link here: %v", err)
		}
	}
	start := func() {
		t.Helper()
		sh := b.sh
		cmd := exec.Command(sh, filepath.ToSlash(refresh))
		cmd.Env = append(os.Environ(), "PATH="+b.inheritedPath()+b.shDirSuffix())
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("the line of the unit: %v\n%s", err, out)
		}
	}
	copied := b.read(clCARoots)

	// No view of process 1: the earlier copy stays as it was, and is not written from itself with the CA once more.
	bind()
	start()
	if got := b.read(clCARoots); got != copied {
		t.Errorf("with the system's file out of reach the copy must stay:\n%s\nwant\n%s", got, copied)
	}

	bind()
	if err := os.WriteFile(system+".outside", []byte(kept+added), 0o644); err != nil {
		t.Fatal(err)
	}
	start()
	if got, want := b.read(clCARoots), kept+added+"\n"+caPEM; got != want {
		t.Errorf("behind the bind the client reads\n%s\nwant\n%s", got, want)
	}

	// A view of process 1 that is the copy too is no source either.
	bind()
	if err := os.Remove(system + ".outside"); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(b.path(clCARoots), system+".outside"); err != nil {
		t.Fatal(err)
	}
	copied = b.read(clCARoots)
	start()
	if got := b.read(clCARoots); got != copied {
		t.Errorf("the copy was written from itself:\n%s\nwant\n%s", got, copied)
	}
}

// T367-S2-1: the client's file of roots is a copy, and a copy made once goes on trusting a root the distribution has since
// removed. The unit of the client writes it again before every start. The test runs the line of the unit as systemd would.
// Mutations: no such line in the drop-in or in a client unit; a script that leaves the copy as it is; one that writes a
// copy without the system's roots when their file is gone or empty; one that leaves its temporary file behind.
func TestClientScriptWritesTheRootsAgainBeforeEveryStartOfTheClient(t *testing.T) {
	clNeedOpenSSL(t)
	caPEM, _ := clZoneCA(t, clCAOpts{pathLen: 0})
	const kept, removed = "# a root that stays\n", "# a root the distribution removes\n"
	for _, tc := range []struct {
		name  string
		doh   bool
		units []string
	}{
		{"DoT", false, []string{clTrustDropIn}},
		{"DoH", true, []string{"etc/systemd/system/ctrlz-doh.service", "etc/systemd/system/ctrlz-doh-fallback.service"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := newClBox(t)
			if err := os.MkdirAll(filepath.Dir(b.path(clGnuTLSRoots)), 0o755); err != nil {
				t.Fatal(err)
			}
			system := func(body string) {
				if err := os.WriteFile(b.path(clGnuTLSRoots), []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			system(kept + removed)
			args, code := []string{"install", "--trust-ca"}, clCode(clCAJSON(t, "", caPEM))
			if tc.doh {
				b.dohProxy()
				b.okDoH()
				args, code = append(args, "--doh"), clCode(clCAJSON(t, `,"doh_path":"/`+clToken+`"`, caPEM))
			}
			before := b.files()
			if out, rc := b.run(code, args...); rc != 0 {
				t.Fatalf("exit %d\n%s", rc, out)
			}
			if got, want := b.read(clCARoots), kept+removed+"\n"+caPEM; got != want {
				t.Fatalf("the roots of the install:\n%s\nwant\n%s", got, want)
			}
			refresh := filepath.ToSlash(b.root) + "/etc/ctrlz-ca/refresh-roots.sh"
			start := func() {
				t.Helper()
				sh := b.sh
				cmd := exec.Command(sh, refresh)
				cmd.Env = append(os.Environ(), "PATH="+b.inheritedPath()+b.shDirSuffix())
				if out, err := cmd.CombinedOutput(); err != nil {
					t.Fatalf("the line of the unit: %v\n%s", err, out)
				}
			}
			for _, u := range tc.units {
				if got := b.read(u); !strings.Contains(got, "\nExecStartPre=-+/bin/sh "+refresh+"\n") {
					t.Errorf("%s does not write the roots again before the client starts:\n%s", u, got)
				}
			}
			system(kept)
			start()
			if got, want := b.read(clCARoots), kept+"\n"+caPEM; got != want {
				t.Errorf("after the system removed a root, the client reads\n%s\nwant\n%s", got, want)
			}
			system("")
			start()
			if got, want := b.read(clCARoots), kept+"\n"+caPEM; got != want {
				t.Errorf("an empty file of the system must leave the earlier copy:\n%s", got)
			}
			for _, f := range b.files() {
				if strings.Contains(f, ".ctrlz-new") {
					t.Errorf("a temporary file was left: %s", f)
				}
			}
			system(kept + removed)
			if out, rc := b.run("", "uninstall"); rc != 0 {
				t.Fatalf("uninstall %d\n%s", rc, out)
			}
			if after := b.files(); strings.Join(after, ",") != strings.Join(before, ",") {
				t.Errorf("left %v", after)
			}
		})
	}
}

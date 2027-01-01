// Package nodeleaf is this repository's one description of the certificate a node mints for a block page.
//
// A node signs its leaves itself (Node internal/blockpage/leaf.go, with LeafLife and LeafBackdate of limits.go), in a module
// this one cannot import. The operating system checks (tools/ostrust) serve a leaf of their own making to real clients, so what
// they prove is worth no more than Mint's likeness to the node's. Form is what both are held to: a unit test holds Mint to it
// on every pull request, and the judge of the lab scenario blockpage holds the leaf that a real node sent to it
// (p6-ops 11.6.1). So a change on either side turns one of the two red instead of leaving the checks to judge another leaf.
package nodeleaf

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/asn1"
	"fmt"
	"math/big"
	"net"
	"slices"
	"strings"
	"time"
)

// The life of a leaf on a node (Node internal/blockpage/limits.go: LeafLife and LeafBackdate).
const (
	Life     = 24 * time.Hour
	Backdate = time.Hour
)

//go:embed testdata/node-leaf.txt
var files embed.FS

// Form is Describe of a node's leaf, as testdata/node-leaf.txt holds it.
func Form() []string {
	form, err := files.ReadFile("testdata/node-leaf.txt")
	if err != nil {
		panic("nodeleaf: " + err.Error()) // it is baked in at build time
	}
	return strings.Split(strings.TrimSpace(strings.ReplaceAll(string(form), "\r\n", "\n")), "\n")
}

// Shape is what differs between one leaf and another.
type Shape struct {
	CN  string
	DNS []string
	IPs []net.IP
}

// Named is the shape of a node's leaf for one name: the name as the alternative name and, when it fits the 64 characters of the
// field, as the common name.
func Named(name string) Shape {
	s := Shape{DNS: []string{name}}
	if len(name) <= 64 {
		s.CN = name
	}
	return s
}

// template is the certificate a node asks x509 for. It is apart from Mint so that a test can change one field of it and see
// that Describe shows the change.
func template(shape Shape, at, notAfterCap time.Time) (*x509.Certificate, error) {
	serial := make([]byte, 16)
	if _, err := rand.Read(serial); err != nil {
		return nil, fmt.Errorf("random: %w", err)
	}
	serial[0] &= 0x7f
	notAfter := at.Add(Life)
	// Not past the intermediate that signs it.
	if notAfter.After(notAfterCap) {
		notAfter = notAfterCap
	}
	return &x509.Certificate{
		SerialNumber:          new(big.Int).SetBytes(serial),
		Subject:               pkix.Name{CommonName: shape.CN},
		DNSNames:              shape.DNS,
		IPAddresses:           shape.IPs,
		NotBefore:             at.Add(-Backdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}, nil
}

// Mint mints a certificate as a node does at the time at: the leaf, then the intermediate, as a node sends them.
func Mint(shape Shape, at time.Time, inter *x509.Certificate, issuerKey, key *ecdsa.PrivateKey) (*tls.Certificate, error) {
	tmpl, err := template(shape, at, inter.NotAfter)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, inter, &key.PublicKey, issuerKey)
	if err != nil {
		return nil, fmt.Errorf("leaf: %w", err)
	}
	return &tls.Certificate{Certificate: [][]byte{der, inter.Raw}, PrivateKey: key}, nil
}

// oidSAN is the extension of the alternative names (RFC 5280 4.2.1.6).
const oidSAN = "2.5.29.17"

// keyUsages are the names of the bits of x509.KeyUsage, the lowest first.
func keyUsages() []string {
	return []string{"digitalSignature", "contentCommitment", "keyEncipherment", "dataEncipherment", "keyAgreement",
		"keyCertSign", "cRLSign", "encipherOnly", "decipherOnly"}
}

func extKeyUsage(u x509.ExtKeyUsage) string {
	switch u {
	case x509.ExtKeyUsageAny:
		return "any"
	case x509.ExtKeyUsageServerAuth:
		return "serverAuth"
	case x509.ExtKeyUsageClientAuth:
		return "clientAuth"
	case x509.ExtKeyUsageCodeSigning:
		return "codeSigning"
	case x509.ExtKeyUsageEmailProtection:
		return "emailProtection"
	case x509.ExtKeyUsageTimeStamping:
		return "timeStamping"
	case x509.ExtKeyUsageOCSPSigning:
		return "ocspSigning"
	default:
		return fmt.Sprintf("number %d", u)
	}
}

// Describe writes a chain, as a server sent it, as sorted lines that say everything a client could judge about its leaf, the
// first certificate, for the name visited. The name is written NAME, so two leaves of one form give the same lines whatever
// name they are for. Nothing is left out: a subject attribute, an alternative name, an extension or a field that this code does
// not know is a line of its own. What differs between any two leaves (the serial, the key, the signature, the dates and the
// intermediate's own subject) is described by what it must be and not by its value.
func Describe(visited string, sent []*x509.Certificate) []string {
	if len(sent) == 0 {
		return []string{"sent 0"}
	}
	leaf := sent[0]
	word := func(v string) string {
		if v == visited {
			return "NAME"
		}
		return fmt.Sprintf("%q", v)
	}
	out := []string{
		fmt.Sprintf("sent %d", len(sent)),
		fmt.Sprintf("version %d", leaf.Version),
		"signature " + leaf.SignatureAlgorithm.String(),
		"key " + keyKind(leaf.PublicKey),
		fmt.Sprintf("life %d", int64(leaf.NotAfter.Sub(leaf.NotBefore)/time.Second)),
		fmt.Sprintf("serial positive=%v at-most-16-bytes=%v", leaf.SerialNumber.Cmp(new(big.Int)) > 0, len(leaf.SerialNumber.Bytes()) <= 16),
	}
	for i, c := range sent[1:] {
		out = append(out, fmt.Sprintf("sent[%d] ca=%v", i+1, c.IsCA))
	}
	if len(sent) > 1 {
		out = append(out, fmt.Sprintf("sent[1] issued sent[0]=%v", bytes.Equal(leaf.RawIssuer, sent[1].RawSubject) && leaf.CheckSignatureFrom(sent[1]) == nil))
	}

	var subject pkix.RDNSequence
	if rest, err := asn1.Unmarshal(leaf.RawSubject, &subject); err != nil || len(rest) != 0 {
		out = append(out, "subject unreadable")
	}
	for _, set := range subject {
		for _, a := range set {
			out = append(out, fmt.Sprintf("subject %s=%s", a.Type, word(fmt.Sprint(a.Value))))
		}
	}
	if len(subject) == 0 {
		out = append(out, "subject empty")
	}

	for _, e := range leaf.Extensions {
		out = append(out, fmt.Sprintf("extension %s critical=%v", e.Id, e.Critical))
		if e.Id.String() == oidSAN {
			out = append(out, alternativeNames(e.Value, word)...)
		}
	}
	for bit, name := range keyUsages() {
		if leaf.KeyUsage&(1<<bit) != 0 {
			out = append(out, "keyusage "+name)
		}
	}
	for _, u := range leaf.ExtKeyUsage {
		out = append(out, "extkeyusage "+extKeyUsage(u))
	}
	for _, u := range leaf.UnknownExtKeyUsage {
		out = append(out, "extkeyusage "+u.String())
	}
	switch {
	case !leaf.BasicConstraintsValid:
		out = append(out, "basicconstraints absent")
	default:
		out = append(out, fmt.Sprintf("basicconstraints ca=%v pathlen=%d", leaf.IsCA, leaf.MaxPathLen))
	}
	// crypto/x509 reads past the two unique identifiers of RFC 5280 4.1.2.8 without keeping them.
	out = append(out, uniqueIDs(leaf.RawTBSCertificate)...)
	slices.Sort(out)
	return out
}

func keyKind(pub any) string {
	switch k := pub.(type) {
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name
	case *rsa.PublicKey:
		return fmt.Sprintf("RSA %d", k.N.BitLen())
	default:
		return fmt.Sprintf("%T", pub)
	}
}

// alternativeNames reads the extension itself: crypto/x509 keeps only the kinds it knows, and a name of another kind is still
// a name of the certificate.
func alternativeNames(value []byte, word func(string) string) []string {
	var seq asn1.RawValue
	if rest, err := asn1.Unmarshal(value, &seq); err != nil || len(rest) != 0 || !seq.IsCompound {
		return []string{"san unreadable"}
	}
	var out []string
	for rest := seq.Bytes; len(rest) > 0; {
		var n asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &n); err != nil {
			return append(out, "san unreadable")
		}
		switch {
		case n.Class != asn1.ClassContextSpecific:
			out = append(out, fmt.Sprintf("san class %d", n.Class))
		case n.Tag == 2:
			out = append(out, "san dns="+word(string(n.Bytes)))
		case n.Tag == 7:
			out = append(out, "san ip="+word(net.IP(n.Bytes).String()))
		default:
			out = append(out, fmt.Sprintf("san kind %d", n.Tag))
		}
	}
	return out
}

func uniqueIDs(tbs []byte) []string {
	var seq asn1.RawValue
	if _, err := asn1.Unmarshal(tbs, &seq); err != nil {
		return []string{"tbs unreadable"}
	}
	var out []string
	for rest := seq.Bytes; len(rest) > 0; {
		var f asn1.RawValue
		var err error
		if rest, err = asn1.Unmarshal(rest, &f); err != nil {
			return append(out, "tbs unreadable")
		}
		// Tag 0 is the version and tag 3 the extensions, both described above.
		if f.Class == asn1.ClassContextSpecific && (f.Tag == 1 || f.Tag == 2) {
			out = append(out, fmt.Sprintf("unique-id %d", f.Tag))
		}
	}
	return out
}

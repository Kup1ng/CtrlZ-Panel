package acme

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// keyForms are the ways a printer shows the bytes of a key: a byte slice (%v, %d, %#v, %x, %X, %s, %q) and a number with its machine words.
func keyForms(raw []byte) []string {
	goSyntax := make([]string, len(raw))
	for i, c := range raw {
		goSyntax[i] = fmt.Sprintf("0x%x", c)
	}
	quoted := strconv.Quote(string(raw))
	n := new(big.Int).SetBytes(raw)
	words := n.Bits()
	wordsDec, wordsGo := make([]string, len(words)), make([]string, len(words))
	for i, w := range words {
		wordsDec[i], wordsGo[i] = strconv.FormatUint(uint64(w), 10), fmt.Sprintf("0x%x", uint(w))
	}
	return []string{
		strings.Trim(fmt.Sprintf("%d", raw), "[]"), strings.Join(goSyntax, ", "), fmt.Sprintf("%x", raw), fmt.Sprintf("%X", raw), string(raw),
		quoted[1 : len(quoted)-1], n.String(), n.Text(16), strings.ToUpper(n.Text(16)), strings.Join(wordsDec, " "), strings.Join(wordsGo, ", "),
	}
}

// What the package keeps a private key or the EAB HMAC in must not give it away to a formatting verb: a log line or a panic message that prints the holder would be the
// whole leak. fmt reads unexported fields by reflection and, for a verb that does not fit a pointer, opens one level behind it, so each holder is printed
// bare, behind a pointer and inside another struct. Catches: a key held as bytes, or one pointer too close to the printer.
func TestNoVerbPrintsAKeyOfTheIssuer(t *testing.T) {
	acmeKey, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(acmeKey)
	if err != nil {
		t.Fatal(err)
	}
	sealer, err := NewSealer(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	account, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	accountRaw, err := account.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	h := newHarness(t)
	h.iss.cfg.Sealer = sealer

	const hmac = "Zm9yLXRoZS1jYS1vbmx5LWhtYWM"
	eab := EAB{Kid: "kid-1", HMAC: secret.New(hmac)}

	type holder struct{ inner any }
	holders := map[string]any{
		"EAB":           eab,
		"*EAB":          &eab,
		"Sealer":        *sealer,
		"*Sealer":       sealer,
		"Config":        h.iss.cfg,
		"Issuer":        *h.iss,
		"*Issuer":       h.iss,
		"legoUser":      legoUser{key: account},
		"*legoUser":     &legoUser{key: account},
		"ObtainRequest": ObtainRequest{Names: []string{"a.example.ir"}, Key: account},
	}
	for name, v := range holders {
		holders["a struct holding "+name] = holder{v}
	}
	secrets := append(keyForms(acmeKey.Bytes()), keyForms(accountRaw)...)
	secrets = append(secrets, keyForms([]byte(hmac))...)
	for name, v := range holders {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q", "%x", "%X", "%d", "%o", "%b", "%c", "%U", "%p", "%t", "%f"} {
			out := fmt.Sprintf(verb, v)
			for n, s := range secrets {
				if strings.Contains(out, s) {
					t.Errorf("%s printed with %s gives a key away (form %d)", name, verb, n)
					break
				}
			}
		}
	}
}

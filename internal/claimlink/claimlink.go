// Package claimlink makes and screens the claim link of an Endpoint (docs/specs/p3-endpoints.md 7.5, D82).
//
// A value is 130 bits written as 26 lower-case base32 characters with no padding (the grammar of resolver_id): 80 random bits
// from the CSPRNG followed by a 50-bit tag, the first 50 bits of the auth_mac MAC under the label claim_link_tag over the 80
// random bits. The tag is a filter and never the credential: a value whose tag checks costs the database one lookup and earns
// the budget of its own hash, so a stranger who sends random text can neither spend the budget of the network behind a shared
// address nor reach the database; nobody without the key makes a value whose tag checks, and guessing a live one needs the
// 80 random bits. The value is shorter than a bearer (internal/auth/bearer) on purpose: it is read off a phone and lives until it
// is rotated.
package claimlink

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

const (
	// Len is the length of a value in characters.
	Len = 26
	// RandomBits and TagBits are the two parts of the 130 bits.
	RandomBits = 80
	TagBits    = 50

	alphabet = "abcdefghijklmnopqrstuvwxyz234567"
	randLen  = RandomBits / 8
	tagBytes = (TagBits + 7) / 8
)

// ErrNoKeys is returned by New for a ring that cannot tag under the label.
var ErrNoKeys = errors.New("claimlink: the key ring lacks auth_mac or the claim link label")

// Signer makes and screens values.
type Signer struct{ ring *keyring.Ring }

// New returns a Signer over the ring.
func New(ring *keyring.Ring) (*Signer, error) {
	if ring == nil || !ring.Has(keyring.DomainAuthMAC) || !keyring.PairListed(keyring.DomainAuthMAC, keyring.LabelClaimLink) {
		return nil, ErrNoKeys
	}
	return &Signer{ring: ring}, nil
}

// Mint makes a value and says the number of the auth_mac line that tagged it, which the Endpoint's row keeps
// (endpoints.claim_link_key) so a key removal can count and void the links under an old line.
func (s *Signer) Mint() (value secret.String, key uint16, err error) {
	var random [randLen]byte
	if _, err = rand.Read(random[:]); err != nil {
		return secret.String{}, 0, err
	}
	n, ok := s.ring.Newest(keyring.DomainAuthMAC)
	if !ok {
		return secret.String{}, 0, ErrNoKeys
	}
	full := s.ring.MAC(keyring.DomainAuthMAC, keyring.LabelClaimLink, random[:])
	return secret.New(encode(random[:], full[:tagBytes])), n, nil
}

// Screen checks the shape and the tag of a value with no I/O and returns the number of the key line that made the tag. The text is
// lower-cased first, so the spelling a phone's keyboard capitalises still works; the stored hash (Hash) is of the lower-case form.
func (s *Signer) Screen(text string) (key uint16, canonical string, ok bool) {
	text = strings.ToLower(text)
	random, tag, ok := decode(text)
	if !ok {
		return 0, "", false
	}
	key, ok = s.ring.VerifyMACBits(keyring.DomainAuthMAC, keyring.LabelClaimLink, tag, TagBits, random)
	if !ok {
		return 0, "", false
	}
	return key, text, true
}

// Shaped says whether the text, lower-cased, has the grammar [a-z2-7]{26}. The route reads a value that is shaped but whose tag
// fails differently from one that is not (the first is charged to the source, P3 7.5 step 4).
func Shaped(text string) bool {
	_, _, ok := decode(strings.ToLower(text))
	return ok
}

// Hash is what an Endpoint stores for a value: SHA-256 of its 26 lower-case characters.
func Hash(canonical string) []byte {
	h := sha256.Sum256([]byte(canonical))
	return h[:]
}

// encode writes the 80 random bits and the first TagBits of tag as 26 characters, most significant bit first.
func encode(random, tag []byte) string {
	var bits [Len * 5]byte
	n := 0
	put := func(b []byte, count int) {
		for i := 0; i < count; i++ {
			bits[n] = (b[i/8] >> (7 - uint(i%8))) & 1
			n++
		}
	}
	put(random, RandomBits)
	put(tag, TagBits)
	var out [Len]byte
	for i := range out {
		var v byte
		for j := 0; j < 5; j++ {
			v = v<<1 | bits[i*5+j]
		}
		out[i] = alphabet[v]
	}
	return string(out[:])
}

// decode is the inverse of encode. The tag it returns has its unused low bits zero, as VerifyMACBits compares it.
func decode(text string) (random, tag []byte, ok bool) {
	if len(text) != Len {
		return nil, nil, false
	}
	var bits [Len * 5]byte
	for i := 0; i < Len; i++ {
		v := strings.IndexByte(alphabet, text[i])
		if v < 0 {
			return nil, nil, false
		}
		for j := 0; j < 5; j++ {
			bits[i*5+j] = byte(v>>(4-uint(j))) & 1
		}
	}
	random = make([]byte, randLen)
	tag = make([]byte, tagBytes)
	for i := 0; i < RandomBits; i++ {
		random[i/8] |= bits[i] << (7 - uint(i%8))
	}
	for i := 0; i < TagBits; i++ {
		tag[i/8] |= bits[RandomBits+i] << (7 - uint(i%8))
	}
	return random, tag, true
}

// Press tickets (P3 7.5 Two presses), under the same label as the values (four length-prefixed parts against one, so no MAC serves as both). A confirmed press from a browser must follow an unconfirmed one by a moment: a person who
// double-clicks "Continue" on a link a stranger sent would otherwise confirm in the same instant, before the account code on the
// page could be compared with their own. The first press answers a ticket, a MAC over the link, the source address and the time it was
// made; the confirmed press hands it back and is accepted when the ticket is at least PressMinAge old. Nothing is stored, so the
// check holds across api processes. A script that sends neither Sec-Fetch-Site nor Origin is not a browser and needs no ticket.
const (
	// PressMinAge is the least time between the two presses of a browser; a double click is faster, a person comparing two codes slower.
	PressMinAge = 1500 * time.Millisecond
	// PressMaxAge is how long a ticket stays usable.
	PressMaxAge = 15 * time.Minute

	ticketMACBits = 128
	ticketLabel   = "claim-press-ticket"
)

// ticketEnc is a function and not a package variable: the encoding is immutable, and the lint on package-level state asks for no variable.
func ticketEnc() *base32.Encoding { return base32.StdEncoding.WithPadding(base32.NoPadding) }

func ticketMAC(ring *keyring.Ring, hash []byte, src netip.Addr, at []byte) []byte {
	return ring.MAC(keyring.DomainAuthMAC, keyring.LabelClaimLink, []byte(ticketLabel), hash, srcBytes(src), at)
}

// PressTicket makes the ticket of a first press: the time and the first 128 bits of the MAC, in lower-case base32.
func (s *Signer) PressTicket(canonical string, src netip.Addr, now time.Time) string {
	var at [8]byte
	binary.BigEndian.PutUint64(at[:], uint64(now.UnixMilli()))
	mac := ticketMAC(s.ring, Hash(canonical), src, at[:])
	return strings.ToLower(ticketEnc().EncodeToString(append(at[:], mac[:ticketMACBits/8]...)))
}

// PressTicketAge says whether the ticket is genuine for this link and source, and how old it is. A ticket that does not decode, does
// not check, or was made in the future is not genuine.
func (s *Signer) PressTicketAge(ticket, canonical string, src netip.Addr, now time.Time) (time.Duration, bool) {
	raw, err := ticketEnc().DecodeString(strings.ToUpper(ticket))
	if err != nil || len(raw) != 8+ticketMACBits/8 {
		return 0, false
	}
	if _, ok := s.ring.VerifyMACBits(keyring.DomainAuthMAC, keyring.LabelClaimLink, raw[8:], ticketMACBits,
		[]byte(ticketLabel), Hash(canonical), srcBytes(src), raw[:8]); !ok {
		return 0, false
	}
	age := now.Sub(time.UnixMilli(int64(binary.BigEndian.Uint64(raw[:8]))))
	if age < 0 {
		return 0, false
	}
	return age, true
}

func srcBytes(src netip.Addr) []byte {
	a := src.Unmap().As4()
	return a[:]
}

package keyring

import "testing"

// VerifyMACBits compares the first bits of the MAC under every line of the domain and says which line made the tag; a tag of the wrong
// length, a flipped bit inside the compared bits and another label all fail.
func TestVerifyMACBits(t *testing.T) {
	r, err := NewEphemeral(DomainAuthMAC)
	if err != nil {
		t.Fatal(err)
	}
	part := []byte("eighty random bits")
	full := r.MAC(DomainAuthMAC, LabelClaimLink, part)
	tag := append([]byte(nil), full[:7]...)
	tag[6] &= 0xc0 // 50 bits: six bytes and the top two bits of the seventh
	n, ok := r.VerifyMACBits(DomainAuthMAC, LabelClaimLink, tag, 50, part)
	newest, _ := r.Newest(DomainAuthMAC)
	if !ok || n != newest {
		t.Fatalf("a good tag: %d %v", n, ok)
	}
	bad := append([]byte(nil), tag...)
	bad[3] ^= 0x01
	if _, ok := r.VerifyMACBits(DomainAuthMAC, LabelClaimLink, bad, 50, part); ok {
		t.Error("a flipped bit verified")
	}
	if _, ok := r.VerifyMACBits(DomainAuthMAC, LabelClaimLink, tag[:6], 50, part); ok {
		t.Error("a tag of the wrong length verified")
	}
	if _, ok := r.VerifyMACBits(DomainAuthMAC, LabelClaimLink, tag, 50, []byte("other")); ok {
		t.Error("another body verified")
	}
	if _, ok := r.VerifyMACBits(DomainAuthMAC, LabelSetupShare, tag, 50, part); ok {
		t.Error("another label verified")
	}
	if _, ok := r.VerifyMACBits(DomainAuthMAC, LabelClaimLink, tag, 16, part); ok {
		t.Error("fewer than 32 bits is no tag")
	}
}

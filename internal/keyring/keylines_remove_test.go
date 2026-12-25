package keyring_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The older lines a rotation is done with are taken out, and nothing else changes: the header, the other lines and their bytes
// stay. The newest is never taken out, nor a number the file does not hold. Mutations caught: the newest allowed out, a line
// dropped by the start of its number (1 also dropping 11), an empty list accepted.
func TestRemoveFileLines(t *testing.T) {
	root := secret.NewBytes(bytes.Repeat([]byte{3}, 32))
	file := func(numbers ...uint16) []byte {
		text, err := keyring.FileText(root, keyring.DomainAuthMAC, numbers...)
		if err != nil {
			t.Fatal(err)
		}
		return append([]byte(nil), text.Reveal()...)
	}
	all := file(1, 2, 11)
	got, err := keyring.RemoveFileLines(keyring.DomainAuthMAC, all, []uint16{1})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, file(2, 11)) {
		n, _ := keyring.FileNumbers(keyring.DomainAuthMAC, got)
		t.Errorf("the file without key 1 holds %v, or its other bytes changed", n)
	}
	got, err = keyring.RemoveFileLines(keyring.DomainAuthMAC, all, []uint16{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	if n, _ := keyring.FileNumbers(keyring.DomainAuthMAC, got); !slices.Equal(n, []uint16{11}) {
		t.Errorf("left %v", n)
	}
	for _, numbers := range [][]uint16{nil, {}, {11}, {1, 11}, {3}, {1, 3}} {
		if out, err := keyring.RemoveFileLines(keyring.DomainAuthMAC, all, numbers); !errors.Is(err, keyring.ErrKeyLineRemoval) || out != nil {
			t.Errorf("%v: %v", numbers, err)
		}
	}
	if _, err := keyring.RemoveFileLines(keyring.DomainAdminMAC, all, []uint16{1}); err == nil {
		t.Error("the file of another domain was accepted")
	}
}

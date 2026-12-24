package restore

import "github.com/Kup1ng/CtrlZ-Panel/internal/secret"

// SecretsSet is a `secrets` object of the repository, opened in memory (p7-admin-ops 9.13 item 17). It holds plain secret bytes, so it lives in
// a variable and nowhere else: no file, no log, no error text. Wipe zeroes the bytes; the caller defers it.
//
// The type lives in this package because the placing of the files is restore's (RealHost.PlaceSecrets) and `backup` imports `restore`, not the
// other way round; backup.OpenNewestSecrets makes it.
type SecretsSet struct {
	// Entries are the well-formed entries of the tar by their name in it (`secrets/<name>`, `compose.env`, `trust/<path>`, `backup/<name>`).
	// Each is a secret.Bytes, so printing the set, or a struct that holds it, prints the names and no content. An entry of no bytes is there
	// with the zero Bytes.
	Entries map[string]secret.Bytes
	// Release is the content of the RELEASE entry, trimmed.
	Release string
	// Left are the names that are never placed whatever the release is (`secrets/kek_root`): printed by name.
	Left []string
}

// Wipe zeroes every byte the set holds.
func (s *SecretsSet) Wipe() {
	if s == nil {
		return
	}
	for _, b := range s.Entries {
		b.Wipe()
	}
	s.Entries = nil
}

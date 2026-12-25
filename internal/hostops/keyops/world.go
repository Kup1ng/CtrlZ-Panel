package keyops

import (
	"context"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// World is what a key command reads and changes on the host. Every change is one method, so a test can stop a run after any
// one of them, as a power cut does, and run the command again.
type World interface {
	// KeyFile is the text of kek_<domain> and when it was last written; an error that is os.ErrNotExist when there is none.
	KeyFile(domain string) (secret.Bytes, time.Time, error)
	// WriteKeyFile replaces kek_<domain> in one step, so a stop leaves the old file or the new one.
	WriteKeyFile(domain string, text secret.Bytes) error
	// WritePublic replaces pub_<domain>, the public half that the api reads.
	WritePublic(domain string, text []byte) error
	// Root is kek_root, which only a new key needs.
	Root() (secret.Bytes, error)
	// Rows counts the stored values by the key number they name.
	Rows(ctx context.Context) (Rows, error)
	Record(domain string) (Record, error)
	SaveRecord(domain string, r Record) error
	// Note writes a row of the audit chain (`ctrlz-admin audit-note`).
	Note(ctx context.Context, event, domain string, number uint16) error
	// Recreate starts a container anew, so that it reads the key file as it is now, and waits until it is healthy.
	Recreate(ctx context.Context, service string) error
	// Rewrap re-encrypts the stored values of the domain under its newest key, and fails when some could not be opened.
	Rewrap(ctx context.Context, domain string, how Rewrap) error
	// GiveUp runs the container command that proves what a lost key cannot open and clears it, with its audit rows.
	GiveUp(ctx context.Context, domain string, how Lost, number uint16) error
	// SaveSecrets puts the secrets directory, the key files with it, into the backup when it changed. setUp is false on a
	// server with no backup yet.
	SaveSecrets(ctx context.Context) (setUp bool, err error)
	// Probe asks whether the release in place has the script verbs these commands run. It changes nothing.
	Probe(ctx context.Context) error
	// Opens has the container that holds the key of a domain open every stored value it can read, and counts by the key
	// number each value names. Only user_totp, admin_totp and sms_cred have such a container. It changes nothing.
	Opens(ctx context.Context, domain string) (map[uint16]Opened, error)
	// CleanTemp removes what an interrupted write of a key file left beside it, and says how many files that was.
	CleanTemp() (int, error)
	Now() time.Time
}

// Opened is how many of the values under one key number a container tried, and how many of them it opened.
type Opened struct{ Total, Open int64 }

package keyops

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/backup"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The mode of a key file and of its public half, as scripts/gen-secrets.sh writes every secret (AUTH 8.3): the containers read it
// as whatever user their image runs as, and the directory (0700, root) is what keeps it private. The owner is root, who runs
// this, which is who gen-secrets leaves it to.
const keyFileMode = 0o444

// Host is the World of a panel server.
type Host struct {
	Run hostops.Runner
	// ComposeScript and BackupScript are scripts/host-compose.sh and scripts/host-backup.sh of the current release.
	ComposeScript, BackupScript string
	SecretsDir                  string
	// OpsDir is /var/lib/ctrlz-ops.
	OpsDir string
	// Stdout takes what a container command prints (counts; never a value).
	Stdout io.Writer
	Clock  func() time.Time
	// Secrets writes the secrets set of the backup when the secrets directory changed; setUp is false with no backup.
	Secrets func(ctx context.Context) (setUp bool, err error)
}

var _ World = Host{}

func (h Host) path(name string) string { return filepath.Join(h.SecretsDir, name) }

// KeyFile implements World.
func (h Host) KeyFile(domain string) (secret.Bytes, time.Time, error) {
	path := h.path(keyring.FileName(domain))
	st, err := os.Stat(path)
	if err != nil {
		return secret.Bytes{}, time.Time{}, err
	}
	text, err := secret.BytesFromFile(path)
	if err != nil {
		return secret.Bytes{}, time.Time{}, err
	}
	return text, st.ModTime(), nil
}

// WriteKeyFile implements World. The temporary file has the name of the key file in its own (hostops.WriteAtomic), so CleanTemp
// can tell a leftover of this write from anything else in the directory.
func (h Host) WriteKeyFile(domain string, text secret.Bytes) error {
	return hostops.WriteAtomic(h.SecretsDir, keyring.FileName(domain), text.Reveal(), keyFileMode, nil)
}

// WritePublic implements World.
func (h Host) WritePublic(domain string, text []byte) error {
	return hostops.WriteAtomic(h.SecretsDir, keyring.PublicFileName(domain), text, keyFileMode, nil)
}

// CleanTemp implements World. Only `rekey` writes these names, and it holds the host lock, so no write can be under way.
func (h Host) CleanTemp() (int, error) {
	n := 0
	for _, domain := range keyring.Domains() {
		for _, name := range []string{keyring.FileName(domain), keyring.PublicFileName(domain)} {
			left, err := filepath.Glob(h.path("." + name + ".*.tmp"))
			if err != nil {
				return n, err
			}
			for _, path := range left {
				if err := os.Remove(path); err != nil {
					return n, err
				}
				n++
			}
		}
	}
	return n, nil
}

// Root implements World.
func (h Host) Root() (secret.Bytes, error) { return keyring.LoadRoot(h.path(keyring.RootFileName)) }

// Rows implements World: the counts, asked as the superuser in the postgres container. Its error carries the exit code and never
// psql's words.
func (h Host) Rows(ctx context.Context) (Rows, error) {
	out, err := restore.Psql{Run: h.Run, Script: h.BackupScript}.RunScript(ctx, CountSQL())
	if err != nil {
		return Rows{}, err
	}
	return ParseCounts(out)
}

func (h Host) recordPath(domain string) string {
	return filepath.Join(h.OpsDir, "keys-"+domain+".json")
}

const maxRecord = 64 << 10

// Record implements World.
func (h Host) Record(domain string) (Record, error) {
	b, err := os.ReadFile(h.recordPath(domain))
	if errors.Is(err, os.ErrNotExist) {
		return Record{}, nil
	}
	if err != nil {
		return Record{}, err
	}
	var r Record
	if len(b) > maxRecord || json.Unmarshal(b, &r) != nil {
		return Record{}, fmt.Errorf("%s does not read; move it away to start again", h.recordPath(domain))
	}
	return r, nil
}

// SaveRecord implements World: whole or not at all.
func (h Host) SaveRecord(domain string, r Record) error {
	if err := os.MkdirAll(h.OpsDir, 0o700); err != nil {
		return err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return hostops.WriteAtomic(h.OpsDir, filepath.Base(h.recordPath(domain)), append(b, '\n'), 0o600, nil)
}

// Note implements World.
func (h Host) Note(ctx context.Context, event, domain string, number uint16) error {
	return backup.AdminRecorder{Run: h.Run, Script: h.ComposeScript}.NoteErr(ctx, event,
		map[string]string{"domain": domain, "key-number": strconv.Itoa(int(number))})
}

// verb runs one verb of host-compose.sh and prints what it said.
func (h Host) verb(ctx context.Context, args ...string) error {
	out, err := h.Run.Run(ctx, "sh", append([]string{h.script()}, args...)...)
	if h.Stdout != nil && len(strings.TrimSpace(string(out))) > 0 {
		fmt.Fprintln(h.Stdout, strings.TrimRight(string(out), "\n"))
	}
	return err
}

func (h Host) script() string {
	if h.ComposeScript != "" {
		return h.ComposeScript
	}
	return "/opt/ctrlz/current/scripts/host-compose.sh"
}

// Recreate implements World.
func (h Host) Recreate(ctx context.Context, service string) error {
	return h.verb(ctx, "key-recreate", service)
}

// Rewrap implements World.
func (h Host) Rewrap(ctx context.Context, domain string, how Rewrap) error {
	switch how {
	case RewrapAdmin:
		return h.verb(ctx, "admin-rekey", domain)
	case RewrapKeytool:
		if err := h.removeStaleKeytool(ctx); err != nil {
			return err
		}
		return h.verb(ctx, "keytool-rekey")
	}
	return nil
}

// GiveUp implements World.
func (h Host) GiveUp(ctx context.Context, domain string, how Lost, number uint16) error {
	n := strconv.Itoa(int(number))
	switch how {
	case LostKeytool:
		if err := h.removeStaleKeytool(ctx); err != nil {
			return err
		}
		return h.verb(ctx, "keytool-declare-lost", n)
	case LostAdmin:
		return h.verb(ctx, "admin-declare-lost", domain, n)
	}
	return errors.New("keyops: this domain has no container command for a loss")
}

// Probe implements World: a verb that does nothing, which a script of an older release answers with 2.
func (h Host) Probe(ctx context.Context) error {
	_, err := h.Run.Run(ctx, "sh", h.script(), "key-verbs")
	return err
}

// Opens implements World. The script's output is read and not printed. It takes no lock and reaps nothing: `keys status` runs
// beside other commands, and where the tools container is in use by one of them the count fails and is said to be unchecked.
func (h Host) Opens(ctx context.Context, domain string) (map[uint16]Opened, error) {
	args := []string{h.script(), "admin-key-counts", domain}
	if domain == keyring.DomainUserTOTP {
		args = []string{h.script(), "keytool-counts"}
	}
	out, err := h.Run.Run(ctx, "sh", args...)
	if err != nil {
		return nil, err
	}
	return ParseOpened(string(out))
}

// removeStaleKeytool removes a tools container that an earlier run left (a kill, a power cut). The service has a fixed address,
// the only one the database lets the key tool in from, so a container still running would stop the next one from starting.
func (h Host) removeStaleKeytool(ctx context.Context) error { return h.verb(ctx, "keytool-reap") }

// SaveSecrets implements World.
func (h Host) SaveSecrets(ctx context.Context) (bool, error) {
	if h.Secrets == nil {
		return false, nil
	}
	return h.Secrets(ctx)
}

// Now implements World.
func (h Host) Now() time.Time { return h.Clock() }

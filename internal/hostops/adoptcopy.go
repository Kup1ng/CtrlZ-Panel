package hostops

// Steps 4 and 5 of the window (P7 panel conversion 6.3, 4.2, 4.3): the old stack stops with what only a quiet database can tell read
// first, then its volumes are set aside and copied and its secrets and settings go to the places of the release layout. Nothing of
// the old side is deleted or changed: it is what the way back starts.

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// adoptCountKeys are the names of adopt.json for adoptCountNames: words without a space.
func adoptCountKeys() []string {
	names := adoptCountNames()
	for i, n := range names {
		names[i] = strings.ReplaceAll(strings.ToLower(n), " ", "_")
	}
	return names
}

func adoptCountMap(n []int64) map[string]int64 {
	m := map[string]int64{}
	for i, k := range adoptCountKeys() {
		m[k] = n[i]
	}
	return m
}

// adoptAuditHead makes the line of `audit-verify` from the answer of the verb audit-head. An empty log has a head of no row.
func adoptAuditHead(out string) (string, error) {
	out = strings.TrimSpace(out)
	if out == "" {
		return `{"kind":"head","audit_id":0,"audit_hash":""}`, nil
	}
	id, hash, ok := strings.Cut(out, "|")
	n, err := strconv.ParseInt(id, 10, 64)
	if b, herr := hex.DecodeString(hash); !ok || err != nil || n <= 0 || herr != nil || len(b) != sha256.Size || hash != strings.ToLower(hash) {
		return "", errors.New("the head of the audit log was not read")
	}
	return `{"kind":"head","audit_id":` + strconv.FormatInt(n, 10) + `,"audit_hash":"` + hash + `"}`, nil
}

// adoptPinHex reads the file the hub writes its pin to, base64 text, as the hex adopt.json holds.
func adoptPinHex(out string) (string, error) {
	pin, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil || len(pin) != sha256.Size {
		return "", errors.New("the pin of the hub was not read")
	}
	return hex.EncodeToString(pin), nil
}

func (j *adoptJob) verb(ctx context.Context, limit time.Duration, args ...string) (string, error) {
	return adoptVerb(ctx, j.env.Run, limit, nil, args...)
}

// stopOld is step 4. stopped_at goes to the disk before the first stop: from then on the way back has a stack to start again.
func (j *adoptJob) stopOld(ctx context.Context) error {
	if _, err := j.store.Update(ctx, func(st *AdoptState) { st.StoppedAt = j.now() }); err != nil {
		return err
	}
	if _, err := j.verb(ctx, 80*time.Second, "stop-writers"); err != nil {
		return err
	}
	// Nobody writes now, and the old database still answers: what the copy is held to later.
	out, err := j.verb(ctx, 30*time.Second, "counts")
	if err != nil {
		return err
	}
	counts, ok := parseAdoptCounts(out)
	if !ok {
		return errors.New("the rows were not counted")
	}
	out, err = j.verb(ctx, 30*time.Second, "audit-head")
	if err != nil {
		return err
	}
	head, err := adoptAuditHead(out)
	if err != nil {
		return err
	}
	out, err = j.verb(ctx, 30*time.Second, "hub-pin")
	if err != nil {
		return err
	}
	pin, err := adoptPinHex(out)
	if err != nil {
		return err
	}
	if _, err := j.store.Update(ctx, func(st *AdoptState) {
		st.Counts, st.AuditHead, st.HubPin = adoptCountMap(counts), head, pin
	}); err != nil {
		return err
	}
	if _, err := j.verb(ctx, 90*time.Second, "down"); err != nil {
		return err
	}
	// The image of the server that ran, which `prepare` tagged.
	_, err = j.verb(ctx, 70*time.Second, "pg-shutdown", "ctrlz/postgres:pre-adopt")
	return err
}

// copyOld is step 5: the volumes first, then the secrets and compose.env, then the one new secret.
func (j *adoptJob) copyOld(ctx context.Context) error {
	for _, name := range adoptPlaces() {
		if _, err := j.verb(ctx, 3*time.Minute, "set-aside", name); err != nil {
			return err
		}
	}
	old := filepath.Join(j.env.Paths.Opt, "secrets")
	hashes, err := adoptCopySecrets(old, j.env.Paths.Secrets, j.env.chown)
	if err != nil {
		return fmt.Errorf("copying the secrets: %w", err)
	}
	if err := j.writeComposeEnv(); err != nil {
		return fmt.Errorf("writing compose.env: %w", err)
	}
	if _, err := j.env.Compose(j.k.Dir).Do(ctx, "gen-secrets", j.k.Name); err != nil {
		return errors.New("gen-secrets.sh failed on the copy")
	}
	return adoptSecretsKept(j.env.Paths.Secrets, hashes)
}

// adoptSecretMode is the mode of 4.2: the containers read the files as their own users through a directory closed to all but root,
// and the root key is read by nobody but root.
func adoptSecretMode(name string) os.FileMode {
	if name == "kek_root" {
		return 0o400
	}
	return 0o444
}

// adoptCopySecrets copies the secrets of the old tree into an empty directory of root's and compares each file by its SHA-256, which
// it returns by name. An error names a file and never holds a byte of one.
func adoptCopySecrets(from, to string, chown func(string, int, int) error) (map[string]string, error) {
	entries, err := os.ReadDir(from)
	if err != nil {
		return nil, errors.New("the old secrets do not read")
	}
	if there, err := os.ReadDir(to); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, errors.New("the new directory of the secrets does not read")
	} else if len(there) != 0 {
		return nil, errors.New("the new directory of the secrets is not empty")
	}
	if err := os.MkdirAll(to, 0o700); err != nil {
		return nil, err
	}
	if err := os.Chmod(to, 0o700); err != nil {
		return nil, err
	}
	if err := chown(to, 0, 0); err != nil {
		return nil, err
	}
	hashes := map[string]string{}
	for _, e := range entries {
		name := e.Name()
		if !e.Type().IsRegular() {
			return nil, fmt.Errorf("%s is not a file", name)
		}
		b, err := readCapped(filepath.Join(from, name), adoptSecretCap)
		if err != nil {
			return nil, fmt.Errorf("%s does not read", name)
		}
		if err := WriteAtomic(to, name, b, adoptSecretMode(name), nil); err != nil {
			return nil, fmt.Errorf("%s was not written", name)
		}
		file := filepath.Join(to, name)
		if err := chown(file, 0, 0); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		got, err := adoptFileSHA(file)
		if err != nil || got != sha256Hex(b) {
			return nil, fmt.Errorf("%s was not copied whole", name)
		}
		hashes[name] = got
	}
	return hashes, flushDir(to)
}

// adoptSecretsKept is the check after gen-secrets.sh: every old file has its old hash, and at most the one secret that the release
// adds is new (4.2).
func adoptSecretsKept(dir string, old map[string]string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return errors.New("the copied secrets do not read")
	}
	seen := 0
	for _, e := range entries {
		want, was := old[e.Name()]
		if !was {
			if e.Name() != "clickhouse_backup_password" {
				return fmt.Errorf("gen-secrets.sh made %s, which the old panel did not have", e.Name())
			}
			continue
		}
		seen++
		if got, err := adoptFileSHA(filepath.Join(dir, e.Name())); err != nil || got != want {
			return fmt.Errorf("gen-secrets.sh changed %s", e.Name())
		}
	}
	if seen != len(old) {
		return errors.New("gen-secrets.sh removed a secret")
	}
	return nil
}

// adoptSecretCap bounds a file of the secrets directory: `check` refuses a larger one, and the copy and its comparison read under it.
const adoptSecretCap = 1 << 20

func adoptFileSHA(file string) (string, error) {
	b, err := readCapped(file, adoptSecretCap)
	if err != nil {
		return "", err
	}
	return sha256Hex(b), nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// adoptEnvLines are the lines of compose.env that the conversion sets: where the file and the secrets are now, and the resolvers,
// which the firewall run leaves alone while the run is open (6.4). Every other line of the old .env stays, the hosts included.
func (j *adoptJob) adoptEnvLines() ([]string, error) {
	host, fails := ParseHostFile(j.report.HostFile)
	if len(fails) > 0 {
		return nil, errors.New("the derived firewall.conf does not read")
	}
	lines := []string{"CTRLZ_ENV_FILE=" + filepath.Join(j.env.Host.Etc, "compose.env"), "CTRLZ_SECRETS_DIR=" + j.env.Paths.Secrets}
	dns, _ := WorkerDNSLines(host.Resolvers)
	return append(lines, dns...), nil
}

// writeComposeEnv puts the old .env with those lines into compose.env. It may be written again: step 9 does, in case a run of the
// firewall or a person changed a resolver line in between.
func (j *adoptJob) writeComposeEnv() error {
	file := filepath.Join(j.env.Host.Etc, "compose.env")
	from := file
	if _, err := os.Lstat(file); errors.Is(err, fs.ErrNotExist) {
		from = filepath.Join(j.env.Paths.Opt, "deploy", "compose", ".env")
	} else if err != nil {
		return err
	}
	b, err := readCapped(from, 1<<20)
	if err != nil {
		return errors.New("the settings of the panel do not read")
	}
	lines, err := j.adoptEnvLines()
	if err != nil {
		return err
	}
	text, _ := ReplaceEnvLines(string(b), lines)
	mode := os.FileMode(0o644)
	if fi, err := os.Lstat(from); err == nil {
		// Never wider than the old file was.
		mode = fi.Mode().Perm()&mode | 0o600
	}
	if err := os.MkdirAll(j.env.Host.Etc, 0o755); err != nil {
		return err
	}
	if !holds(file, []byte(text)) {
		return WriteAtomic(j.env.Host.Etc, "compose.env", []byte(text), mode, nil)
	}
	return nil
}

// adoptOldHashes are the hashes of the kek files of a secrets directory, by name (8 check 5).
func adoptOldHashes(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, e := range entries {
		if !strings.HasPrefix(e.Name(), "kek_") {
			continue
		}
		if out[e.Name()], err = adoptFileSHA(filepath.Join(dir, e.Name())); err != nil {
			return nil, err
		}
	}
	// No file at all would make the comparison hold of anything.
	if len(out) == 0 {
		return nil, errors.New("there are no key files")
	}
	return out, nil
}

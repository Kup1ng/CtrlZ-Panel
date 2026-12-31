package restore

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/restore/facts"
	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// The machine side of the rehearsal's checks 3, 8 and 9 (p7-admin-ops 9.13 item 17): a rehearsal database that the release's own one-off containers can log
// in to over a socket, with passwords that exist for this run only. Every docker call is a verb of scripts/host-rehearsal.sh, run through the same Runner as
// the verbs of host-backup.sh; this file writes the files the verbs mount and never puts a password in an argument or an environment.

// The defaults of the rehearsal rig. RehearsalDir is root-only and a tmpfs by the host's /run; the artifact directory is below the ops directory.
const (
	DefaultRehearsalScript = "/opt/ctrlz/current/scripts/host-rehearsal.sh"
	DefaultRehearsalDir    = "/run/ctrlz-rehearsal"
)

// rehearsalRoles (a function, so no package-level slice can be changed) are the roles whose password the rig sets in the rehearsal database.
func rehearsalRoles() []string { return []string{"migrator", "compiler"} }

// oneOffRe holds the two one-offs: the release's migrate and the compiler of its worker.
var oneOffRe = regexp.MustCompile(`^(migrate|worker)$`)

func (h *RealHost) rehearsalScript() string {
	if h.RehearsalScript != "" {
		return h.RehearsalScript
	}
	return DefaultRehearsalScript
}

func (h *RealHost) rehearsalDir() string {
	if h.RehearsalDir != "" {
		return h.RehearsalDir
	}
	return DefaultRehearsalDir
}

// rverb runs one verb of host-rehearsal.sh. The error carries the verb and the exit code, never the output: a one-off's output can quote a row.
func (h *RealHost) rverb(ctx context.Context, verb string, args ...string) (string, error) {
	out, err := h.Run.Run(ctx, "sh", append([]string{h.rehearsalScript(), verb}, args...)...)
	if err != nil {
		return "", fmt.Errorf("rehearsal %s failed (%d)", verb, hostops.ExitCode(err))
	}
	return strings.TrimSpace(string(out)), nil
}

// randomPassword is 32 random bytes in base64url, a value that exists for this run only.
func randomPassword() ([]byte, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return nil, errors.New("no randomness")
	}
	out := []byte(base64.RawURLEncoding.EncodeToString(b))
	clear(b)
	return out, nil
}

// rehearsalHBA admits the two roles that the one-offs use over the socket by scram, the superuser of the container by peer (psql through docker exec), and
// nothing else.
const rehearsalHBA = `local all postgres peer
local ctrlz ctrlz_migrator scram-sha-256
local ctrlz ctrlz_compiler scram-sha-256
local all all reject
host all all all reject
`

// RehearsalStart brings up the rehearsal database for check 3 on the recovered data directory: the directories and the tmpfs, pg_hba.conf, the random
// passwords, the server (with no network), the passwords set from files by psql's backtick, and the release's bootstrap repair. A database that check 2 left
// running under the same name is replaced by the verb, which stops it first.
func (h *RealHost) RehearsalStart(ctx context.Context) error {
	if !strings.HasSuffix(h.PGData, RehearsalSuffix) {
		return errors.New("restore: not a rehearsal host")
	}
	if _, err := h.rverb(ctx, "prepare"); err != nil {
		return err
	}
	base := h.rehearsalDir()
	if err := writeFile0644(filepath.Join(base, "pg_hba.conf"), []byte(rehearsalHBA)); err != nil {
		return err
	}
	h.rpw = map[string]secret.Bytes{}
	for _, r := range append(rehearsalRoles(), "worker") {
		pw, err := randomPassword()
		if err != nil {
			return err
		}
		h.rpw[r] = secret.TakeBytes(pw)
	}
	for _, r := range rehearsalRoles() {
		if err := writeFile0644(filepath.Join(base, "pw", r), h.rpw[r].Reveal()); err != nil {
			return err
		}
	}
	image, err := h.postgresImage(ctx)
	if err != nil {
		return err
	}
	for _, step := range [][]string{{"start", image, h.PGData}, {"setpw"}, {"repair"}} {
		if _, err := h.rverb(ctx, step[0], step[1:]...); err != nil {
			return err
		}
	}
	return nil
}

// writeFile0644 writes a file that a container user other than root reads from the root-only directory above it. The mode is set again after the write,
// since the mode of the write itself is cut by the umask of the operator's shell: under 027 or 077 the rehearsal database (uid 999) could read neither its
// pg_hba.conf nor the password files, and never started.
func writeFile0644(path string, b []byte) error {
	if err := os.WriteFile(path, b, 0o644); err != nil {
		return errors.New("a rehearsal file was not written")
	}
	if err := os.Chmod(path, 0o644); err != nil {
		return errors.New("a rehearsal file was not written")
	}
	return nil
}

// OneOffEnv is the environment file of a one-off: names, paths and numbers, no secret (the passwords are the files of its secrets directory).
func oneOffEnv(kind string) string {
	lines := []string{
		"CTRLZ_DB_HOST=/var/run/postgresql", "CTRLZ_DB_PORT=5432", "CTRLZ_DB_NAME=ctrlz", "CTRLZ_DB_SSLMODE=disable",
		"CTRLZ_ENV=production", "CTRLZ_KEK_DIR=/run/secrets", "GODEBUG=multipathtcp=0",
	}
	// The variables name files below /run/secrets; the file name is joined here so that no line looks like a value (the files hold the run's random passwords).
	file := func(variable, name string) string { return variable + "=" + "/run/secrets/" + name }
	if kind == "migrate" {
		lines = append(lines, file("CTRLZ_DB_PASSWORD_FILE", "pg_migrator_password"), "CTRLZ_D82_ACK_TENANTS=")
	} else {
		lines = append(lines, file("CTRLZ_DB_PASSWORD_FILE", "pg_worker_password"), file("CTRLZ_DB_COMPILER_PASSWORD_FILE", "pg_compiler_password"),
			"CTRLZ_ARTIFACTS_DIR=/var/lib/ctrlz/artifacts", "CTRLZ_LISTEN=127.0.0.1:8083", "CTRLZ_DB_MAX_CONNS=2",
			// The one-off has --memory 1536m (host-rehearsal.sh). Without a soft limit the collector waits for the heap to double,
			// so a compile with more than half of that live is killed, and the rehearsal fails on a healthy server whose worker
			// does the same compile. The number is the live worker's on the profile standard.
			"GOMEMLIMIT=1300MiB")
	}
	return strings.Join(lines, "\n") + "\n"
}

// RehearsalRun runs the release's one-off ("migrate" or "worker", the latter as `--restart-once`) against the rehearsal database. keys are the kek_<domain>
// files of the opened secrets object that the worker reads (from the newest `secrets` object), written to the tmpfs directory of the one-off and nowhere else.
func (h *RealHost) RehearsalRun(ctx context.Context, kind string, keys map[string][]byte) error {
	if !oneOffRe.MatchString(kind) {
		return errors.New("restore: not a one-off of the rehearsal")
	}
	if h.rpw == nil {
		return errors.New("restore: the rehearsal database is not started")
	}
	base := h.rehearsalDir()
	dir := filepath.Join(base, "secrets", kind)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return errors.New("the one-off's secrets directory was not made")
	}
	files := map[string][]byte{}
	if kind == "migrate" {
		files["pg_migrator_password"] = h.rpw["migrator"].Reveal()
	} else {
		files["pg_worker_password"] = h.rpw["worker"].Reveal()
		files["pg_compiler_password"] = h.rpw["compiler"].Reveal()
		// Only the kek files that the release's Compose service lists reach the one-off: it runs no keyring that needs the others (R3-4).
		var listed map[string]bool
		if len(keys) > 0 {
			var err error
			if listed, err = composeServiceSecrets(filepath.Join(h.secretsCfg().ReleaseDir(), "deploy", "compose", "docker-compose.yml"), kind); err != nil {
				return fmt.Errorf("restore: the secrets of the one-off cannot be read from the release's Compose file: %w", err)
			}
		}
		for n, b := range keys {
			if kekOK(n) && listed[n] {
				files[n] = b
			}
		}
	}
	for n, b := range files {
		if err := writeFile0644(filepath.Join(dir, n), b); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(base, kind+".env"), []byte(oneOffEnv(kind)), 0o644); err != nil {
		return errors.New("the one-off's environment file was not written")
	}
	image, err := h.oneOffImage(ctx, kind)
	if err != nil {
		return err
	}
	_, err = h.rverb(ctx, "run", kind, image)
	return err
}

// SweepRehearsal removes everything a rehearsal made: the database and the one-off containers, the tmpfs, /run/ctrlz-rehearsal, the artifact directory, the
// data directory and the feed, and wipes the run's passwords from memory. It runs at the start of every rehearsal, from `restore cleanup` and the nightly run,
// and on every way out of a rehearsal, so what a killed one left (the passwords included) never outlives the next run. Every part is tried and the first
// failures are returned together.
func (h *RealHost) SweepRehearsal(ctx context.Context) error {
	for _, b := range h.rpw {
		b.Wipe()
	}
	h.rpw = nil
	for _, b := range h.chpw {
		b.Wipe()
	}
	h.chpw = nil
	var errs []error
	if _, err := h.rverb(ctx, "teardown"); err != nil {
		errs = append(errs, err)
	}
	s := h // the rig's own host already has the rehearsal's data directory; the live host is turned into it
	if !strings.HasSuffix(h.PGData, RehearsalSuffix) {
		s = h.ForRehearsal()
	}
	if err := s.ScratchStop(ctx); err != nil {
		errs = append(errs, err)
	}
	return errors.Join(errs...)
}

// RehearsalFiles lists, for a test, the files below the rehearsal directory in a stable order.
func (h *RealHost) RehearsalFiles() []string {
	var out []string
	_ = filepath.WalkDir(h.rehearsalDir(), func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			out = append(out, strings.TrimPrefix(filepath.ToSlash(p), filepath.ToSlash(h.rehearsalDir())+"/"))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// DefaultRehearsalArtifacts is where the one-off compiler writes its blobs and snapshot (the same path host-rehearsal.sh makes and removes).
const DefaultRehearsalArtifacts = "/var/lib/ctrlz-ops/rehearsal/artifacts"

// CatalogConfigSeq is the highest config_log.seq any head line of the catalog names, the floor's second input (9.8).
func CatalogConfigSeq(lines []catalog.Line) int64 { return catalogConfigSeq(lines) }

// ScratchScripter makes the scratch database a facts.Scripter, so the replay of check 5 and the restart of check 9 run on the rehearsal and not on the live one.
func (h *RealHost) ScratchScripter() facts.Scripter { return scratchScripter{h} }

type scratchScripter struct{ h *RealHost }

func (s scratchScripter) RunScript(ctx context.Context, script string) (string, error) {
	return s.h.ScratchRun(ctx, script)
}

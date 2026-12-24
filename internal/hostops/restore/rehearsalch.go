package restore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/secret"
)

// Check 7 of a rehearsal on a machine with no panel (J4, p7-admin-ops 9.13 item 20). There is no live ClickHouse to stage the newest set beside, so the rig starts a
// ClickHouse of its own from the staged release's image (scripts/host-rehearsal.sh ch-start): the entrypoint and the sizes are the Compose service's own, read
// from the staged release's docker-compose.yml, and the six passwords are random values of this run in the rig's tmpfs. Nothing of it reaches a network, and
// everything of it goes on every way out.

// DefaultRehearsalCH is the directory of the rig's ClickHouse (data/ and backups/), the one host-rehearsal.sh makes and removes. The host tool opens the plain zip
// in its backups directory, as it does in the live volume.
const DefaultRehearsalCH = "/var/lib/ctrlz-ops/rehearsal/ch"

// chRoles are the six users whose password file the entrypoint of the service reads.
func chRoles() []string {
	return []string{"migrator", "ingest", "api", "preview", "janitor", "backup"}
}

var (
	chEnvNameRe  = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	chEnvValueRe = regexp.MustCompile(`^[0-9A-Za-z._-]{0,64}$`)
	chDefaultRe  = regexp.MustCompile(`^\$\{[A-Z][A-Z0-9_]*:-([0-9A-Za-z._-]*)\}$`)
	chMemoryRe   = regexp.MustCompile(`^[0-9]+[kmg]?$`)
)

// composeService is what the rig needs of one service of the release's Compose file.
type composeService struct {
	Entrypoint  []string       `yaml:"entrypoint"`
	Environment map[string]any `yaml:"environment"`
	MemLimit    any            `yaml:"mem_limit"`
}

// readComposeService reads one service of the Compose file as text. Nothing in the file is run.
func readComposeService(composeFile, service string) (composeService, error) {
	f, err := os.Open(composeFile)
	if err != nil {
		return composeService{}, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > maxComposeFile {
		return composeService{}, errors.New("the Compose file cannot be read or is over its size limit")
	}
	var doc struct {
		Services map[string]composeService `yaml:"services"`
	}
	if err := yaml.NewDecoder(f).Decode(&doc); err != nil {
		return composeService{}, errors.New("the Compose file does not read")
	}
	svc, ok := doc.Services[service]
	if !ok {
		return composeService{}, errors.New("the Compose file has no such service")
	}
	return svc, nil
}

// composeServiceEntrypoint is the script of a service whose entrypoint is `[/bin/sh, -c, SCRIPT]`, with the Compose escape `$$` read as `$`. The rig runs that very
// text as a file, so the start wrapper that the live service runs is the one the rehearsal exercises. A `$` that is not part of `$$` is an interpolation of
// Compose, which this reader does not do: it refuses, so a service that starts to use one stops the rehearsal until the reader is taught (fail closed).
func composeServiceEntrypoint(composeFile, service string) (string, error) {
	svc, err := readComposeService(composeFile, service)
	if err != nil {
		return "", err
	}
	if len(svc.Entrypoint) != 3 || svc.Entrypoint[0] != "/bin/sh" || svc.Entrypoint[1] != "-c" || svc.Entrypoint[2] == "" {
		return "", errors.New("the service's entrypoint is not /bin/sh -c SCRIPT")
	}
	var sb strings.Builder
	script := svc.Entrypoint[2]
	for i := 0; i < len(script); i++ {
		if script[i] != '$' {
			sb.WriteByte(script[i])
			continue
		}
		if i+1 >= len(script) || script[i+1] != '$' {
			return "", errors.New("the service's entrypoint has an interpolation, which the rig does not do")
		}
		sb.WriteByte('$')
		i++
	}
	return sb.String(), nil
}

// composeServiceEnvironment is the environment of a service as the lines of an env file: each key with a literal value, or with the default of `${NAME:-default}`,
// and CLICKHOUSE_SKIP_USER_SETUP=1 whether or not the service lists it. The values are sizes and one switch, never a secret; any other shape refuses. The lines
// are sorted so the same file gives the same bytes.
func composeServiceEnvironment(composeFile, service string) ([]string, error) {
	svc, err := readComposeService(composeFile, service)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for k, v := range svc.Environment {
		if !chEnvNameRe.MatchString(k) {
			return nil, errors.New("the service's environment names a variable that is not a plain name")
		}
		s, ok := v.(string)
		if !ok {
			return nil, errors.New("the service's environment has a value that is not text")
		}
		if m := chDefaultRe.FindStringSubmatch(s); m != nil {
			s = m[1]
		}
		if !chEnvValueRe.MatchString(s) {
			return nil, fmt.Errorf("the value of %s in the service's environment is neither a plain word nor ${NAME:-default}", k)
		}
		out[k] = s
	}
	out["CLICKHOUSE_SKIP_USER_SETUP"] = "1"
	var lines []string
	for k, v := range out {
		lines = append(lines, k+"="+v)
	}
	sort.Strings(lines)
	return lines, nil
}

// composeServiceMemory is the default of the service's `mem_limit: ${NAME:-2304m}`, or its literal value.
func composeServiceMemory(composeFile, service string) (string, error) {
	svc, err := readComposeService(composeFile, service)
	if err != nil {
		return "", err
	}
	s, ok := svc.MemLimit.(string)
	if !ok {
		return "", errors.New("the service's memory limit is not text")
	}
	if m := chDefaultRe.FindStringSubmatch(s); m != nil {
		s = m[1]
	}
	if !chMemoryRe.MatchString(s) {
		return "", errors.New("the service's memory limit is not a size")
	}
	return s, nil
}

// RehearsalCHStart brings up the rig's own ClickHouse for check 7: the directories and the tmpfs, six random passwords as files, the Compose service's entrypoint
// and sizes, the server (no network), and the database `ctrlz`. The migrator holds ALL on ctrlz.*, which includes creating the database; the migrations are not run,
// since the backup's own table definitions are what is restored. A start that fails removes what it made.
func (h *RealHost) RehearsalCHStart(ctx context.Context) (err error) {
	if !strings.HasSuffix(h.PGData, RehearsalSuffix) {
		return errors.New("restore: not a rehearsal host")
	}
	composeFile := filepath.Join(h.secretsCfg().ReleaseDir(), "deploy", "compose", "docker-compose.yml")
	entry, err := composeServiceEntrypoint(composeFile, "clickhouse")
	if err != nil {
		return fmt.Errorf("restore: the ClickHouse service's start wrapper cannot be read from the release: %w", err)
	}
	env, err := composeServiceEnvironment(composeFile, "clickhouse")
	if err != nil {
		return fmt.Errorf("restore: the ClickHouse service's environment cannot be read from the release: %w", err)
	}
	mem, err := composeServiceMemory(composeFile, "clickhouse")
	if err != nil {
		return fmt.Errorf("restore: the ClickHouse service's memory limit cannot be read from the release: %w", err)
	}
	if h.ImageOf == nil {
		return errors.New("restore: the rig's ClickHouse needs the staged release's image list")
	}
	image, err := h.serviceImage(ctx, "clickhouse", nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = h.RehearsalCHStop(context.WithoutCancel(ctx))
		}
	}()
	if _, err = h.rverb(ctx, "prepare"); err != nil {
		return err
	}
	base := h.rehearsalDir()
	pwDir := filepath.Join(base, "secrets", "clickhouse")
	if err = os.MkdirAll(pwDir, 0o755); err != nil {
		return errors.New("the rig's ClickHouse secrets directory was not made")
	}
	h.chpw = map[string]secret.Bytes{}
	for _, r := range chRoles() {
		pw, perr := randomPassword()
		if perr != nil {
			return perr
		}
		h.chpw[r] = secret.TakeBytes(pw)
		if err = writeFile0644(filepath.Join(pwDir, "clickhouse_"+r+"_password"), h.chpw[r].Reveal()); err != nil {
			return err
		}
	}
	if err = writeFile0644(filepath.Join(base, "ch-entry.sh"), []byte(entry)); err != nil {
		return err
	}
	if err = writeFile0644(filepath.Join(base, "ch.env"), []byte(strings.Join(env, "\n")+"\n")); err != nil {
		return err
	}
	if _, err = h.rverb(ctx, "ch-start", image, mem); err != nil {
		return err
	}
	if _, err = h.RehearsalCHRun(ctx, "CREATE DATABASE IF NOT EXISTS ctrlz;\n"); err != nil {
		return err
	}
	return nil
}

// RehearsalCHRun runs SQL in the rig's ClickHouse as ctrlz_migrator, the same user and client that the live check uses (ch-client is `client.sh migrator` in the
// container). The SQL is on standard input, and an error carries the exit code only: what the client printed can hold a row.
func (h *RealHost) RehearsalCHRun(ctx context.Context, sql string) (string, error) {
	out, err := h.Run.RunStdin(ctx, strings.NewReader(sql), "sh", h.rehearsalScript(), "ch-client")
	if err != nil {
		return "", errors.New("the rig's ClickHouse statement failed")
	}
	return string(out), nil
}

// RehearsalCHStop removes the rig's ClickHouse (its container and directories) and the files that held its passwords, and wipes them from memory. It is tried
// whatever fails, and runs on every way out of check 7.
func (h *RealHost) RehearsalCHStop(ctx context.Context) error {
	for _, b := range h.chpw {
		b.Wipe()
	}
	h.chpw = nil
	var errs []error
	if _, err := h.rverb(ctx, "ch-stop"); err != nil {
		errs = append(errs, err)
	}
	base := h.rehearsalDir()
	for _, p := range []string{filepath.Join(base, "secrets", "clickhouse"), filepath.Join(base, "ch-entry.sh"), filepath.Join(base, "ch.env")} {
		if err := os.RemoveAll(p); err != nil {
			errs = append(errs, errors.New("a file of the rig's ClickHouse was not removed"))
		}
	}
	return errors.Join(errs...)
}

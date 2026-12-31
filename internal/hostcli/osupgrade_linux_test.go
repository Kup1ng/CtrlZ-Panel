//go:build linux

package hostcli

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostlock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// `os upgrade FILE` through the command, not only through hostops.OSUpgrade: the exit code of each end (10.9 items 9 and 10: "guarded as
// bundle import", a note that cannot be written ends as exit 4), the open restore, and the lock another command holds. These take the host
// lock, so they run on Linux.

// osCLIRunner stands for the host: it counts the runs of `sh apply-debs.sh os --stage DIR`, answers them as told, and says the
// versions of the installed packages and how dpkg orders them.
type osCLIRunner struct {
	calls int
	args  []string
	err   error
	pkgs  string
}

func (r *osCLIRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	switch {
	case name == "dpkg-query":
		return []byte(r.pkgs), nil
	case name == "systemctl":
		return nil, nil
	case name == "sh" && len(args) == 2 && args[1] == "health":
		return nil, nil // no container runs
	case name == "sh" && args[0] == "-c":
		return nil, nil // every pair is older
	}
	r.calls++
	r.args = args
	return nil, r.err
}

func (r *osCLIRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

// osCLIRec is the admin container's record and note, with a note that can be made to fail.
type osCLIRec struct{ noteErr error }

func (osCLIRec) Record(context.Context, opsrec.Record) error { return nil }
func (r osCLIRec) NoteErr(context.Context, string, map[string]string) error {
	return r.noteErr
}

// cliDeb is the smallest package the judge of Docker reads: a control file with the name and the version.
func cliDeb(t *testing.T, pkg, version string) string {
	t.Helper()
	var control bytes.Buffer
	tw := tar.NewWriter(&control)
	body := "Package: " + pkg + "\nVersion: " + version + "\nArchitecture: amd64\n"
	if err := tw.WriteHeader(&tar.Header{Name: "./control", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte(body)); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar", control.Bytes()}} {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", m.name, "0", "0", "0", "100644", len(m.body))
		b.Write(m.body)
		if len(m.body)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// osSetFile writes a signed os_debs set of curl and the extra packages, "name" at version 2 each, and returns its path: the reader of an
// archive checks names, hashes and the signature, the judge of Docker reads the control files, and the script is the fake runner.
func (h *bundleImpHost) osSetFile(extra ...string) string {
	h.t.Helper()
	files := map[string]string{"apply-debs.sh": "#!/bin/sh\n", "packages.txt": "curl\n", "debs/curl_1_amd64.deb": cliDeb(h.t, "curl", "1")}
	for _, p := range extra {
		files["debs/"+p+"_2_amd64.deb"] = cliDeb(h.t, p, "2")
	}
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_OS_DEBS, Version: h.version, MinVersion: 1, CreatedAt: bundleImpNow.Unix(), ExpiresAt: bundleImpNow.Unix() + 86400, Tag: "os"}
	for _, n := range names {
		sum := sha256.Sum256([]byte(files[n]))
		m.Files = append(m.Files, &signv1.FileEntry{Path: n, Sha256: sum[:], Size: uint64(len(files[n]))})
	}
	payload, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		h.t.Fatal(err)
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(m.Kind), Payload: payload}
	for _, k := range h.keys {
		env.Signatures = append(env.Signatures, &signv1.Signature{KeyId: manifest.KeyID(k.Public().(ed25519.PublicKey)), Sig: ed25519.Sign(k, manifest.SigningInput(env.PayloadType, env.Payload))})
	}
	var buf bytes.Buffer
	if err := manifest.WriteArchive(&buf, env, m, func(p string) (io.ReadCloser, error) { return io.NopCloser(strings.NewReader(files[p])), nil }); err != nil {
		h.t.Fatal(err)
	}
	p := filepath.Join(h.t.TempDir(), "os.ctrlz")
	if err := os.WriteFile(p, buf.Bytes(), 0o644); err != nil {
		h.t.Fatal(err)
	}
	return p
}

func (h *bundleImpHost) osEnv(run *osCLIRunner, rec osCLIRec) Env {
	e := h.env()
	e.Ops.Run = run
	e.Ops.Rec = rec
	e.Ops.Paths.HostTool.StateDir = filepath.Join(h.t.TempDir(), "host")
	// No panel upgrade is open: the state is read below a directory of this test, never the machine's own.
	e.Backup.Paths.Ops = h.t.TempDir()
	return e
}

func TestOSUpgradeCommandExitCodes(t *testing.T) {
	ctx := context.Background()
	osDebs := func(h *bundleImpHost) uint64 {
		v, err := trust.ReadVersions(h.trustDir)
		if err != nil {
			t.Fatal(err)
		}
		return v.OSDebs
	}

	t.Run("a good set is exit 0 and raises os_debs", func(t *testing.T) {
		h := newBundleImpHost(t)
		run := &osCLIRunner{}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", h.osSetFile()}); got != ExitOK {
			t.Fatalf("exit %d: %s", got, h.stderr.String())
		}
		if run.calls != 1 || osDebs(h) != h.version {
			t.Errorf("calls %d, os_debs %d, want 1 and %d", run.calls, osDebs(h), h.version)
		}
		// The same set again is nothing to do, and no program starts.
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", h.osSetFile()}); got != ExitOK || run.calls != 1 {
			t.Errorf("the same set: exit %d, calls %d", got, run.calls)
		}
	})

	// The codes of the script are the command's own (p6-ops 7.3), and --repair reaches the script. Mutation: answering 1 for every
	// failure, or dropping the flag on the way.
	t.Run("a code of the script is the exit code", func(t *testing.T) {
		h := newBundleImpHost(t)
		run := &osCLIRunner{err: &hostops.ExitError{Name: "sh", Code: 14}}
		file := h.osSetFile()
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", file, "--repair"}); got != 14 {
			t.Fatalf("exit %d: %s", got, h.stderr.String())
		}
		if len(run.args) != 5 || run.args[4] != "--repair" {
			t.Errorf("the script was run with %v", run.args)
		}
		if !strings.Contains(h.stderr.String(), "sudo ctrlz os upgrade "+file+" --repair") || osDebs(h) != 0 {
			t.Errorf("os_debs %d, stderr %q", osDebs(h), h.stderr.String())
		}
	})

	// A set that moves Docker is asked about: no answer is no, and nothing runs; --yes is the answer given ahead. Mutation: taking
	// an empty input for yes, or going on without the question.
	t.Run("a Docker update is confirmed or refused", func(t *testing.T) {
		h := newBundleImpHost(t)
		run := &osCLIRunner{pkgs: "installed docker-ce 1\n"}
		file := h.osSetFile("docker-ce")
		e := h.osEnv(run, osCLIRec{})
		e.Stdin = strings.NewReader("")
		if got := runOS(ctx, e, []string{"upgrade", file}); got != ExitNoConfirm || run.calls != 0 || osDebs(h) != 0 {
			t.Fatalf("exit %d, calls %d: %s", got, run.calls, h.stderr.String())
		}
		if !strings.Contains(h.stdout.String(), "docker-ce 1 -> 2") || !strings.Contains(h.stdout.String(), "stops the panel") {
			t.Errorf("the operator is not told: %q", h.stdout.String())
		}
		e = h.osEnv(run, osCLIRec{})
		e.Stdin = strings.NewReader("y\n")
		if got := runOS(ctx, e, []string{"upgrade", file}); got != ExitOK || run.calls != 1 {
			t.Fatalf("answered y: exit %d, calls %d: %s", got, run.calls, h.stderr.String())
		}
		h = newBundleImpHost(t)
		run = &osCLIRunner{pkgs: "installed docker-ce 1\n"}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", "--yes", h.osSetFile("docker-ce")}); got != ExitOK || run.calls != 1 {
			t.Fatalf("--yes: exit %d, calls %d: %s", got, run.calls, h.stderr.String())
		}
	})

	// An open upgrade of the panel starts and stops the containers a Docker restart would take down under it, so such a set is refused
	// even with --yes; a set that leaves Docker alone goes on. Mutation: not reading the upgrade's state before the question.
	t.Run("a Docker update waits for an open upgrade", func(t *testing.T) {
		h := newBundleImpHost(t)
		run := &osCLIRunner{pkgs: "installed docker-ce 1\n"}
		e := h.osEnv(run, osCLIRec{})
		if err := (hostops.UpgradeStateStore{Dir: e.Backup.Paths.Ops}).Write(&hostops.UpgradeState{}); err != nil {
			t.Fatal(err)
		}
		if got := runOS(ctx, e, []string{"upgrade", "--yes", h.osSetFile("docker-ce")}); got != ExitFailed || run.calls != 0 || osDebs(h) != 0 {
			t.Fatalf("exit %d, calls %d: %s", got, run.calls, h.stderr.String())
		}
		if !strings.Contains(h.stderr.String(), "an upgrade is open") {
			t.Errorf("the reason is not said: %q", h.stderr.String())
		}
		ops := e.Backup.Paths.Ops
		e = h.osEnv(run, osCLIRec{})
		e.Backup.Paths.Ops = ops
		if got := runOS(ctx, e, []string{"upgrade", h.osSetFile()}); got != ExitOK || run.calls != 1 {
			t.Errorf("a set without Docker: exit %d, calls %d: %s", got, run.calls, h.stderr.String())
		}
	})

	t.Run("a script that fails is exit 1 and changes no version", func(t *testing.T) {
		h := newBundleImpHost(t)
		run := &osCLIRunner{err: &hostops.ExitError{Name: "sh", Code: 100}}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", h.osSetFile()}); got != ExitFailed {
			t.Fatalf("exit %d: %s", got, h.stderr.String())
		}
		if osDebs(h) != 0 || !strings.Contains(h.stderr.String(), "os upgrade") {
			t.Errorf("os_debs %d, stderr %q", osDebs(h), h.stderr.String())
		}
	})

	// A note that cannot be written ends as exit 4: the set is installed, the operator is told, and the version is raised.
	// Mutation: dropping the NotePending line answers 0 for a run whose audit event is missing.
	t.Run("a note that cannot be written is exit 4", func(t *testing.T) {
		h := newBundleImpHost(t)
		run := &osCLIRunner{}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{noteErr: errors.New("admin is down")}), []string{"upgrade", h.osSetFile()}); got != ExitPartial {
			t.Fatalf("exit %d: %s", got, h.stderr.String())
		}
		if osDebs(h) != h.version {
			t.Errorf("os_debs %d: the installed set is not recorded", osDebs(h))
		}
	})

	// Guarded as bundle import: an open restore stops it before a program starts (ExitRestore), and so does a lock another command holds.
	// Mutation: passing needRestoreClosed=false starts apt in the middle of a restore.
	t.Run("an open restore is refused", func(t *testing.T) {
		h := newBundleImpHost(t)
		if err := os.WriteFile(h.restore, []byte(`{"finished_at":null}`), 0o600); err != nil {
			t.Fatal(err)
		}
		run := &osCLIRunner{}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", h.osSetFile()}); got != ExitRestore || run.calls != 0 || osDebs(h) != 0 {
			t.Errorf("exit %d, calls %d, os_debs %d", got, run.calls, osDebs(h))
		}
	})
	t.Run("a held lock is exit 31", func(t *testing.T) {
		h := newBundleImpHost(t)
		held, err := hostlock.Acquire(ctx, h.lock, "ctrlz-host install", 0)
		if err != nil {
			t.Fatal(err)
		}
		defer held.Release()
		run := &osCLIRunner{}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", h.osSetFile()}); got != ExitLockBusy || run.calls != 0 {
			t.Errorf("exit %d, calls %d", got, run.calls)
		}
		if !strings.Contains(h.stderr.String(), "ctrlz-host install") {
			t.Errorf("the holder is not named: %q", h.stderr.String())
		}
	})
	t.Run("an older set is refused", func(t *testing.T) {
		h := newBundleImpHost(t)
		if err := trust.UpdateVersions(h.trustDir, func(v *trust.Versions) { v.OSDebs = h.version + 1 }); err != nil {
			t.Fatal(err)
		}
		run := &osCLIRunner{}
		if got := runOS(ctx, h.osEnv(run, osCLIRec{}), []string{"upgrade", h.osSetFile()}); got != ExitFailed || run.calls != 0 {
			t.Errorf("exit %d, calls %d", got, run.calls)
		}
	})
}

//go:build linux

package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"io"
	"os"
	"path/filepath"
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

// osCLIRunner stands for `sh apply-debs.sh os --stage DIR`: it records the calls and answers as told.
type osCLIRunner struct {
	calls int
	err   error
}

func (r *osCLIRunner) Run(context.Context, string, ...string) ([]byte, error) {
	r.calls++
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

// osSetFile writes a signed os_debs set (the file names of the set, whatever their content: the reader of an archive checks names, hashes and
// the signature, and the script is the fake runner) and returns its path.
func (h *bundleImpHost) osSetFile() string {
	h.t.Helper()
	files := map[string]string{"apply-debs.sh": "#!/bin/sh\n", "packages.txt": "curl\n", "debs/curl_1_amd64.deb": "deb"}
	m := &signv1.Manifest{Kind: signv1.Kind_KIND_OS_DEBS, Version: h.version, MinVersion: 1, CreatedAt: bundleImpNow.Unix(), ExpiresAt: bundleImpNow.Unix() + 86400, Tag: "os"}
	for _, n := range []string{"apply-debs.sh", "debs/curl_1_amd64.deb", "packages.txt"} {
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

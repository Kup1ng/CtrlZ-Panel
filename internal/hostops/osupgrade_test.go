package hostops

import (
	"archive/tar"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/opsrec"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// shRunner stands for the one program the os upgrade starts. It records each call and looks at the stage when it is called, which is
// the only moment the stage exists.
type shRunner struct {
	calls  [][]string
	out    string
	err    error
	staged map[string]string
}

func (r *shRunner) Run(_ context.Context, name string, args ...string) ([]byte, error) {
	r.calls = append(r.calls, append([]string{name}, args...))
	if len(args) == 4 {
		r.staged = map[string]string{}
		_ = filepath.WalkDir(args[3], func(p string, d os.DirEntry, _ error) error {
			if d != nil && !d.IsDir() {
				b, _ := os.ReadFile(p)
				rel, _ := filepath.Rel(args[3], p)
				r.staged[filepath.ToSlash(rel)] = string(b)
			}
			return nil
		})
	}
	return []byte(r.out), r.err
}

func (r *shRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

type osKit struct {
	k     *installKit
	trust string
	state string
	run   *shRunner
	out   *bytes.Buffer
}

func newOSKit(t *testing.T, osDebs uint64) *osKit {
	t.Helper()
	k := newInstallKit(t)
	d := t.TempDir()
	o := &osKit{k: k, trust: filepath.Join(d, "trust"), state: filepath.Join(d, "state"), run: &shRunner{}, out: &bytes.Buffer{}}
	if err := os.MkdirAll(o.trust, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(o.trust, trust.RootFile), k.rootBytes, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.Panel = "26.12.0"; v.OSDebs = osDebs }); err != nil {
		t.Fatal(err)
	}
	return o
}

func (o *osKit) cfg(archive string) OSUpgradeConfig {
	return OSUpgradeConfig{Archive: archive, TrustDir: o.trust, StateDir: o.state, Now: func() time.Time { return installNow }, Run: o.run, Out: o.out}
}

// miniDeb is the smallest .deb the builder reads: the ar magic, a debian-binary, a control.tar with one file and an empty data.tar.
func miniDeb(t *testing.T, pkg string) string {
	t.Helper()
	tarOf := func(files map[string]string) []byte {
		var b bytes.Buffer
		tw := tar.NewWriter(&b)
		for n, c := range files {
			if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
				t.Fatal(err)
			}
			if _, err := tw.Write([]byte(c)); err != nil {
				t.Fatal(err)
			}
		}
		if err := tw.Close(); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	member := func(name string, body []byte) {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", name, "0", "0", "0", "100644", len(body))
		b.Write(body)
		if len(body)%2 == 1 {
			b.WriteByte('\n')
		}
	}
	member("debian-binary", []byte("2.0\n"))
	member("control.tar", tarOf(map[string]string{"./control": "Package: " + pkg + "\nVersion: 1\nArchitecture: amd64\nDescription: x\n"}))
	member("data.tar", tarOf(nil))
	return b.String()
}

func osSet(t *testing.T) map[string]string {
	return map[string]string{"apply-debs.sh": "#!/bin/sh\n", "packages.txt": "curl\n", "debs/curl_1_amd64.deb": miniDeb(t, "curl")}
}

func (o *osKit) archive(t *testing.T, files map[string]string, ago time.Duration) (string, uint64) {
	t.Helper()
	return o.k.kindArchiveAt(t, signv1.Kind_KIND_OS_DEBS, files, installNow.Add(-ago), 1), manifest.VersionNumber(installNow.Add(-ago).Unix())
}

func (o *osKit) versions(t *testing.T) trust.Versions {
	t.Helper()
	v, err := trust.ReadVersions(o.trust)
	if err != nil {
		t.Fatal(err)
	}
	return v
}

func (o *osKit) stageLeft(t *testing.T) []string {
	t.Helper()
	ents, _ := os.ReadDir(filepath.Join(o.state, "os"))
	var n []string
	for _, e := range ents {
		n = append(n, e.Name())
	}
	return n
}

// `ctrlz os upgrade` (p7-admin-ops 10.9 item 10): the set is read through ReadArchive for kind os_debs, staged, run with the script of
// the set, and only a success raises os_debs.
func TestOSUpgrade(t *testing.T) {
	ctx := context.Background()

	t.Run("installs the set and records the reboot", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		o.run.out = "installing\nctrlz-install: reboot_required\n"
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || !res.Done || !res.RebootRequired || res.Version != ver {
			t.Fatalf("result %+v, err %v", res, err)
		}
		v := o.versions(t)
		if v.OSDebs != ver || !v.RebootRequired || v.Panel != "26.12.0" {
			t.Errorf("versions.json = %+v", v)
		}
		// Mutation: running the script from the release tree, or without the stage, changes these arguments.
		if len(o.run.calls) != 1 || o.run.calls[0][0] != "sh" || o.run.calls[0][2] != "os" || o.run.calls[0][3] != "--stage" ||
			filepath.Base(o.run.calls[0][1]) != "apply-debs.sh" || filepath.Dir(o.run.calls[0][1]) != o.run.calls[0][4] {
			t.Errorf("the call was %v", o.run.calls)
		}
		for _, f := range []string{"apply-debs.sh", "packages.txt", "debs/curl_1_amd64.deb"} {
			if o.run.staged[f] == "" {
				t.Errorf("%s was not staged for the script", f)
			}
		}
		if left := o.stageLeft(t); len(left) != 0 {
			t.Errorf("the stage was not removed: %v", left)
		}
	})

	t.Run("no reboot line, no flag", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch, _ := o.archive(t, osSet(t), 2*time.Hour)
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || res.RebootRequired || o.versions(t).RebootRequired {
			t.Fatalf("result %+v, err %v, versions %+v", res, err, o.versions(t))
		}
	})

	t.Run("the same version is nothing to do", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver }); err != nil {
			t.Fatal(err)
		}
		res, err := OSUpgrade(ctx, o.cfg(arch))
		if err != nil || res.Done || len(o.run.calls) != 0 {
			t.Fatalf("result %+v, err %v, calls %v", res, err, o.run.calls)
		}
		if left := o.stageLeft(t); len(left) != 0 {
			t.Errorf("a stage was left: %v", left)
		}
	})

	t.Run("an older set is refused", func(t *testing.T) {
		// Mutation: passing 0 as `highest` installs it.
		o := newOSKit(t, 0)
		arch, ver := o.archive(t, osSet(t), 2*time.Hour)
		if err := trust.UpdateVersions(o.trust, func(v *trust.Versions) { v.OSDebs = ver + 1 }); err != nil {
			t.Fatal(err)
		}
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil || len(o.run.calls) != 0 {
			t.Fatalf("an older set: %v, calls %v", err, o.run.calls)
		}
	})

	t.Run("a failing script changes nothing", func(t *testing.T) {
		o := newOSKit(t, 5)
		arch, _ := o.archive(t, osSet(t), 2*time.Hour)
		o.run.err = &ExitError{Name: "sh", Code: 1}
		o.run.out = "ctrlz-install: reboot_required\n"
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil {
			t.Fatal("a failing script was a success")
		}
		if v := o.versions(t); v.OSDebs != 5 || v.RebootRequired {
			t.Errorf("versions.json = %+v after a failure", v)
		}
		if left := o.stageLeft(t); len(left) != 0 {
			t.Errorf("the stage was kept: %v", left)
		}
	})

	t.Run("a file outside the three names is refused whole", func(t *testing.T) {
		o := newOSKit(t, 0)
		files := osSet(t)
		files["evil.sh"] = "x"
		arch, _ := o.archive(t, files, 2*time.Hour)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); !errors.Is(err, errOSSetFile) || len(o.run.calls) != 0 {
			t.Fatalf("an extra file: %v, calls %v", err, o.run.calls)
		}
	})

	t.Run("another kind is refused", func(t *testing.T) {
		o := newOSKit(t, 0)
		arch := o.k.releaseArchiveAt(t, osSet(t), installNow.Add(-time.Hour), 1)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err == nil || len(o.run.calls) != 0 {
			t.Fatalf("a panel release as an os set: %v", err)
		}
	})

	t.Run("a stage an earlier run left is cleared first", func(t *testing.T) {
		o := newOSKit(t, 0)
		old := filepath.Join(o.state, "os", "123")
		if err := os.MkdirAll(old, 0o700); err != nil {
			t.Fatal(err)
		}
		arch, _ := o.archive(t, osSet(t), 2*time.Hour)
		if _, err := OSUpgrade(ctx, o.cfg(arch)); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Lstat(old); err == nil {
			t.Error("the stage of an earlier run is still there")
		}
	})
}

func TestOSStageNameAcceptsOnlyTheSetsFiles(t *testing.T) {
	for name, want := range map[string]bool{
		"apply-debs.sh": true, "packages.txt": true, "debs/a_1.deb": true,
		"debs/.deb": false, "debs/x/a.deb": false, "evil.sh": false, "debs/a.sh": false, "a/apply-debs.sh": false, "debs": false,
	} {
		if got := osStageName(name); got != want {
			t.Errorf("osStageName(%q) = %v, want %v", name, got, want)
		}
	}
}

// A good run writes one upgrade run of class os and the note os.upgraded with the reboot flag; a failed script writes a failed run and no
// note; a note that cannot be written leaves the install done and says so. Mutation: dropping the record or the note, or writing the note
// for a failed run, fails one line.
func TestOSUpgradeRecordsItsRunAndNote(t *testing.T) {
	ctx := context.Background()
	o := newOSKit(t, 0)
	arch, ver := o.archive(t, osSet(t), 2*time.Hour)
	o.run.out = "ctrlz-install: reboot_required\n"
	rec := &fakeRec{}
	cfg := o.cfg(arch)
	cfg.Rec = rec
	if res, err := OSUpgrade(ctx, cfg); err != nil || res.NotePending {
		t.Fatalf("%+v %v", res, err)
	}
	// The row is written at the start and again at the end under one id (10.9 item 7), so a run that dies inside apt is on the page.
	// Mutation: recording only after the script leaves no running row.
	if len(rec.runs) != 2 || rec.runs[0].State != opsrec.StateRunning || rec.runs[0].ID != rec.runs[1].ID || rec.runs[0].FinishedAt != "" {
		t.Fatalf("runs %+v", rec.runs)
	}
	if rec.runs[1].Kind != opsrec.KindUpgrade || rec.runs[1].State != opsrec.StateOK || rec.runs[1].Detail["class"] != "os" || rec.runs[1].Detail["reboot_required"] != true || fmt.Sprint(rec.runs[1].Detail["manifest_version"]) != fmt.Sprint(ver) {
		t.Fatalf("runs %+v", rec.runs)
	}
	if len(rec.notes) != 1 || rec.notes[0] != "os.upgraded" || rec.fields["os.upgraded"]["reboot_required"] != "true" {
		t.Errorf("notes %v %v", rec.notes, rec.fields)
	}

	o = newOSKit(t, 5)
	arch, _ = o.archive(t, osSet(t), 2*time.Hour)
	o.run.err = &ExitError{Name: "sh", Code: 1}
	rec = &fakeRec{}
	cfg = o.cfg(arch)
	cfg.Rec = rec
	if _, err := OSUpgrade(ctx, cfg); err == nil {
		t.Fatal("a failing script was a success")
	}
	if len(rec.runs) != 2 || rec.runs[0].State != opsrec.StateRunning || rec.runs[1].State != opsrec.StateFailed || rec.runs[1].Detail["error"] != "failed" || len(rec.notes) != 0 {
		t.Errorf("runs %+v notes %v", rec.runs, rec.notes)
	}

	o = newOSKit(t, 0)
	arch, _ = o.archive(t, osSet(t), 2*time.Hour)
	rec = &fakeRec{failNote: map[string]bool{"os.upgraded": true}}
	cfg = o.cfg(arch)
	cfg.Rec = rec
	if res, err := OSUpgrade(ctx, cfg); err != nil || !res.Done || !res.NotePending {
		t.Fatalf("a refused note: %+v %v", res, err)
	}
}

// ctxRec is a recorder that refuses what it is asked on a cancelled context, as the real one does (it runs a program under ctx).
type ctxRec struct{ fakeRec }

func (c *ctxRec) Record(ctx context.Context, rec opsrec.Record) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return c.fakeRec.Record(ctx, rec)
}

// A run that is cut (Ctrl-C or SIGTERM while apt works) has a running row from its start and a failed row at its end, written on a context
// that is no longer cancelled, so the class has the interrupted run to show and the upgrade_failed watch has something to judge (10.9 item 7).
// Mutation: ending the run with the cancelled context leaves the row running for ever.
func TestOSUpgradeInterruptedRunHasARunningRowAndAFailedEnd(t *testing.T) {
	o := newOSKit(t, 5)
	arch, _ := o.archive(t, osSet(t), 2*time.Hour)
	ctx, cancel := context.WithCancel(context.Background())
	run := &cancelRunner{shRunner: o.run, cancel: cancel}
	rec := &ctxRec{}
	cfg := o.cfg(arch)
	cfg.Run, cfg.Rec = run, rec
	if _, err := OSUpgrade(ctx, cfg); err == nil {
		t.Fatal("an interrupted run was a success")
	}
	if len(rec.runs) != 2 || rec.runs[0].State != opsrec.StateRunning || rec.runs[1].State != opsrec.StateFailed || rec.runs[0].ID != rec.runs[1].ID {
		t.Fatalf("runs %+v", rec.runs)
	}
	if v := o.versions(t); v.OSDebs != 5 || len(rec.notes) != 0 {
		t.Errorf("versions %+v notes %v after an interrupted run", v, rec.notes)
	}
}

type cancelRunner struct {
	*shRunner
	cancel context.CancelFunc
}

func (r *cancelRunner) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	r.cancel()
	_, _ = r.shRunner.Run(ctx, name, args...)
	return nil, ctx.Err()
}

func (r *cancelRunner) RunStdin(ctx context.Context, _ io.Reader, name string, args ...string) ([]byte, error) {
	return r.Run(ctx, name, args...)
}

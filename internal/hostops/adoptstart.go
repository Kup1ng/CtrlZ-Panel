package hostops

// `ctrlz adopt start FILE` (P7 panel conversion 6.1, 6.3 step 1): it asks everything the job will ask, so that the owner, who is
// still awake, reads a refusal at once, and then starts the job and returns. The job asks it all again, since it is the one that acts.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

const (
	// adoptRequestName is what `start` hands to the job: which FILE, under which run id. The job takes it away as it reads it.
	adoptRequestName = "start.json"
	// adoptStartResultName is why the job changed nothing, for `status`.
	adoptStartResultName = "start-result.json"
	// adoptRequestAge is how long a request holds: a job that is started by hand much later must not act on it.
	adoptRequestAge = 10 * time.Minute
)

// The words of the refusals that only `start` and the job have; those of `check` are theirs too.
const (
	AdoptNotPrepared  = "not_prepared"
	AdoptInputsDiffer = "inputs_differ"
	// AdoptRenewing is a certificate renewal that runs: it stops and starts Caddy by itself, inside the window.
	AdoptRenewing = "renew_running"
	AdoptWebCert  = "web_cert_unreadable"
	// AdoptChecksSlow is step 1 taking so long that the job might not finish it.
	AdoptChecksSlow = "checks_too_slow"
	// AdoptArmFailed is a run that could not be opened; it is also the code of adopt.json for step 2.
	AdoptArmFailed = "arm_failed"
)

// The units of the old certificate script, which must not run while the panel is converted: it stops and starts Caddy.
func adoptRenewals() []string {
	return []string{"ctrlz-acme-renew.service", "ctrlz-acme-recover.service"}
}

type adoptRequest struct {
	Run     string `json:"run"`
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
	Release string `json:"release"`
	At      string `json:"at"`
}

type adoptStartResult struct {
	Run     string         `json:"run"`
	At      string         `json:"at"`
	Refused []AdoptRefusal `json:"refused"`
}

// adoptChecked is what step 1 found and the later steps use.
type adoptChecked struct {
	report   AdoptReport
	prepared AdoptPrepared
	k        KeptRelease
	// certs are the web certificates the panel shows now, by host (8 check 6).
	certs map[string]string
}

// AdoptStartReport is the answer of `adopt start`.
type AdoptStartReport struct {
	// Adopted says the panel is converted already: nothing was done, and Release and AdoptedAt say which and when.
	Adopted            bool
	Release, AdoptedAt string
	Refused            []AdoptRefusal
	Notes              []string
	// Run is the id of the run that was started.
	Run string
}

// adoptPrecheck is step 1 of 6.3: the check whole, a rehearsal that is recent and of this file, the same firewall.conf, a release
// that still verifies, no renewal at work and a panel that shows its certificates. It changes nothing. sha is empty for `start`.
func adoptPrecheck(ctx context.Context, env AdoptWindowEnv, file, sha string) (*adoptChecked, []AdoptRefusal) {
	var refused []AdoptRefusal
	refuse := func(word, detail string) { refused = append(refused, AdoptRefusal{Word: word, Detail: detail}) }
	c := &adoptChecked{}
	var err error
	if c.prepared, err = ReadAdoptPrepared(env.Guard.Work, env.Now()); err != nil {
		refuse(AdoptNotPrepared, "there is no rehearsal of the last 6 hours: run `adopt prepare` with this file first")
	}
	c.report = *AdoptCheck(ctx, env.AdoptCheckEnv, file)
	if c.report.Adopted {
		refuse(AdoptLeftover, "the panel is adopted already")
		return nil, refused
	}
	refused = append(refused, c.report.Refused...)
	if err == nil {
		if c.report.ArchiveSHA256 != c.prepared.ArchiveSHA256 || c.report.Release != c.prepared.Release ||
			(sha != "" && sha != c.report.ArchiveSHA256) {
			refuse(AdoptInputsDiffer, "FILE is not the release file that was rehearsed")
		}
		kept, rerr := readCapped(filepath.Join(env.Guard.Work, adoptNewDir, "firewall.conf"), 1<<20)
		if rerr != nil || string(kept) != c.report.HostFile {
			refuse(AdoptInputsDiffer, "the firewall.conf derived now is not the one `prepare` printed: run `prepare` again and read it")
		}
		if c.k, rerr = adoptKeptRelease(env, c.prepared.Release); rerr != nil {
			refuse(AdoptNotPrepared, "the rehearsed release is not whole under releases/: "+rerr.Error())
		}
	}
	if err := adoptNoRenewal(ctx, env); err != nil {
		refuse(AdoptRenewing, "a certificate renewal is at work: "+err.Error())
	}
	old, err := readCapped(filepath.Join(env.Paths.Opt, "deploy", "compose", ".env"), 1<<20)
	if err == nil {
		c.certs, err = webCerts(ctx, env, adoptWebHosts(string(old)))
	}
	if err != nil {
		refuse(AdoptWebCert, "the certificates the panel shows now were not read, so they could not be compared later")
	}
	if len(refused) > 0 {
		return nil, refused
	}
	return c, nil
}

// adoptKeptRelease is the release `prepare` unpacked, verified again against the installed root: it is about to run as root.
func adoptKeptRelease(env AdoptWindowEnv, name string) (KeptRelease, error) {
	tree, err := adoptTree(env)
	if err != nil {
		return KeptRelease{}, err
	}
	k, err := tree.Read(name)
	if err != nil {
		return KeptRelease{}, err
	}
	return k, tree.VerifyKept(k)
}

func adoptTree(env AdoptWindowEnv) (ReleaseTree, error) {
	root, err := trust.ReadRootFile(filepath.Join(env.Paths.Trust, trust.RootFile))
	if err != nil {
		return ReleaseTree{}, errors.New("the installed root.json does not read")
	}
	return ReleaseTree{Opt: env.Paths.Opt, Trust: env.Paths.Trust, Root: root, Trusted: env.Trusted}, nil
}

func adoptNoRenewal(ctx context.Context, env AdoptWindowEnv) error {
	for _, u := range adoptRenewals() {
		state, err := env.guard().activeState(ctx, u)
		if err != nil {
			return err
		}
		if !stopped(state) {
			return fmt.Errorf("%s is %s", u, state)
		}
	}
	return nil
}

// AdoptStart asks step 1 and starts the job. The caller holds the host lock, which the job waits for.
func AdoptStart(ctx context.Context, env AdoptWindowEnv, file string) (*AdoptStartReport, error) {
	env = env.limited()
	r := &AdoptStartReport{}
	if f := env.store().Load(); f.Finished && f.State.Result == "adopted" {
		r.Adopted, r.Release, r.AdoptedAt = true, f.State.Release, f.State.FinishedAt
		return r, nil
	}
	guard := env.guard()
	v, err := guard.Verdict()
	if err != nil {
		return nil, err
	}
	if v.Action != AdoptNothing {
		return nil, fmt.Errorf("%w: %s", ErrAdoptRunOpen, v.Say)
	}
	state, err := guard.activeState(ctx, AdoptJobUnit)
	if err != nil {
		return nil, err
	}
	if !stopped(state) {
		return nil, fmt.Errorf("%w: %s is %s", ErrAdoptRunOpen, AdoptJobUnit, state)
	}
	abs, err := filepath.Abs(file)
	if err != nil {
		return nil, errors.New("hostops: the path of the release file does not resolve")
	}
	// Measured on the clock that no time source steps, over what the job's limit of step 1 covers.
	began, err := env.sinceBoot()
	if err != nil {
		return nil, fmt.Errorf("hostops: the time since boot does not read: %w", err)
	}
	if err := RemoveAdoptScratch(ctx, env.Run, env.Guard); err != nil {
		r.Refused = []AdoptRefusal{{Word: AdoptScratchLeft, Detail: err.Error()}}
		return r, nil
	}
	checked, refused := adoptPrecheck(ctx, env, abs, "")
	ended, err := env.sinceBoot()
	if err != nil {
		return nil, fmt.Errorf("hostops: the time since boot does not read: %w", err)
	}
	took := fmt.Sprintf("the checks took %d s; the job cuts them off at %d s", (ended-began)/time.Second, adoptStep1Limit/time.Second)
	if ended-began > adoptStartChecksMax {
		refused = append(refused, AdoptRefusal{Word: AdoptChecksSlow, Detail: fmt.Sprintf("%s and `start` takes no more than %d s: "+
			"find what keeps the disk or the CPU busy and run it again", took, adoptStartChecksMax/time.Second)})
	}
	if len(refused) > 0 {
		r.Refused = refused
		return r, nil
	}
	r.Release, r.Notes = checked.k.Name, append(checked.report.Notes, took)
	if note := adoptHourNote(env.Now()); note != "" {
		r.Notes = append(r.Notes, note)
	}
	req := adoptRequest{Run: newRunID(), File: abs, SHA256: checked.report.ArchiveSHA256, Release: checked.k.Name,
		At: env.Now().UTC().Format(time.RFC3339)}
	b, err := json.Marshal(req)
	if err != nil {
		return nil, err
	}
	if err := os.Remove(filepath.Join(env.Guard.Work, adoptStartResultName)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("removing the answer of the last start: %w", err)
	}
	if err := WriteAtomic(env.Guard.Work, adoptRequestName, b, 0o600, nil); err != nil {
		return nil, fmt.Errorf("writing the request: %w", err)
	}
	if err := guard.StartJob(ctx); err != nil {
		return nil, err
	}
	r.Run = req.Run
	return r, nil
}

// adoptHourNote warns of the hours of 6.5. It is a note and no refusal: the proof runs start at any hour.
func adoptHourNote(now time.Time) string {
	t := now.UTC()
	minute := t.Hour()*60 + t.Minute()
	if minute >= 1*60+20 && minute <= 2*60+15 {
		return ""
	}
	return "it is " + t.Format("15:04") + "Z: the night window of this conversion is 01:20Z to 02:15Z, and 01:00Z to 01:15Z is the certificate timer's"
}

// takeAdoptRequest reads and removes what `start` left for the job.
func takeAdoptRequest(work string, now time.Time) (adoptRequest, error) {
	none := errors.New("hostops: there is no request of `adopt start`: the job is started by it alone")
	file := filepath.Join(work, adoptRequestName)
	b, err := readCapped(file, 64<<10)
	if err != nil {
		return adoptRequest{}, none
	}
	if err := os.Remove(file); err != nil {
		return adoptRequest{}, fmt.Errorf("taking the request of `adopt start`: %w", err)
	}
	var req adoptRequest
	if json.Unmarshal(b, &req) != nil || req.Run == "" || req.File == "" || req.SHA256 == "" {
		return adoptRequest{}, none
	}
	at, err := time.Parse(time.RFC3339, req.At)
	if err != nil || now.Sub(at) > adoptRequestAge || at.Sub(now) > time.Minute {
		return adoptRequest{}, errors.New("hostops: the request of `adopt start` is old: run `adopt start` again")
	}
	return req, nil
}

func writeAdoptStartResult(env AdoptWindowEnv, run string, refused []AdoptRefusal) error {
	b, err := json.Marshal(adoptStartResult{Run: run, At: env.Now().UTC().Format(time.RFC3339), Refused: refused})
	if err != nil {
		return err
	}
	if err := WriteAtomic(env.Guard.Work, adoptStartResultName, b, 0o600, nil); err != nil {
		return fmt.Errorf("writing the answer of the job: %w", err)
	}
	return nil
}

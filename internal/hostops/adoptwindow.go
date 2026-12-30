package hostops

// The window of `ctrlz adopt` (P7 panel conversion 6.3 to 6.5): what `start`, the job, `status` and the finish of a run share. The
// run itself is adoptjob.go, its steps adoptfiles.go (4.1), adoptcopy.go (4.2, 4.3), adopttakeover.go and adoptverify.go (8), its
// end adoptfinish.go.
//
// Time is the one rule of all of them. Nobody is awake while the run goes on, so no outside call may wait for ever and the sum of
// the limits stays under that of the unit that runs them; the deadline timer (adoptdeadline.go) is what holds when both fail.

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

const (
	// AdoptWindowLimit is WINDOW_LIMIT_MIN of the night (6.5): the run ends, or the way back starts, ten minutes after it was armed.
	AdoptWindowLimit = adoptDeadline
	// AdoptClosedMax is WINDOW_CLOSED_MAX_MIN: the deadline and then the whole TimeoutStartSec of the way back, when its first try
	// works.
	AdoptClosedMax = AdoptWindowLimit + adoptBackTimeout
	// adoptJobTimeout and adoptBackTimeout are TimeoutStartSec of the two units (RenderAdoptJob, RenderAdoptBack).
	adoptJobTimeout  = 900 * time.Second
	adoptBackTimeout = 720 * time.Second
	// AdoptHostLockWait is how long the job waits for the host lock: `start` holds it until its own end, and a timer's run of another
	// command may hold it for a moment.
	AdoptHostLockWait = time.Minute
)

// The limits of the steps of 6.3. The panel is closed in steps 3 to 10, and their limits add up to less than the deadline (step 8
// takes that of the rehearsal, at most adoptStep8Max). With the wait for the host lock and the steps around them they stay under
// TimeoutStartSec of the job.
const (
	adoptStep1Limit  = 90 * time.Second  // the checks again
	adoptStep2Limit  = 45 * time.Second  // the state file, the arming and the copy of the host files
	adoptStep3Limit  = 10 * time.Second  // the gate
	adoptStep4Limit  = 85 * time.Second  // the old writers stop (45 s grace), the counts, the old stack down
	adoptStep5Limit  = 50 * time.Second  // the volumes and the secrets
	adoptStep6Limit  = 40 * time.Second  // the host takeover
	adoptStep7Limit  = 40 * time.Second  // the data services
	adoptStep8Min    = 40 * time.Second  // bootstrap-repair, the migrations and checks 3, 4 and 7
	adoptStep8Max    = 130 * time.Second // prepare refuses a rehearsal above 120 s
	adoptStep9Limit  = 70 * time.Second  // the applications
	adoptStep10Limit = 105 * time.Second // the other checks of 8
	adoptStep11Limit = 10 * time.Second  // the commit
	adoptFinishLimit = 90 * time.Second  // the finish, after the window
	// adoptStartChecksMax is what step 1 may take in `start`. The job cuts the same checks off at adoptStep1Limit, and a host that
	// needs nearly that long would be accepted while somebody is awake and refused at night.
	adoptStartChecksMax = 60 * time.Second
	// adoptCallMax ends one call of a program that no step bounds more tightly.
	adoptCallMax = 2 * time.Minute
)

// adoptStep8Limit is the time of step 8: that of the rehearsal and 10 seconds (6.3), within the two ends.
func adoptStep8Limit(migrateSeconds int) time.Duration {
	d := time.Duration(migrateSeconds)*time.Second + 10*time.Second
	return max(adoptStep8Min, min(d, adoptStep8Max))
}

// AdoptWindowEnv is what `adopt start`, the job and the finish of a run need beyond what `prepare` has.
type AdoptWindowEnv struct {
	AdoptPrepareEnv
	// Script runs the verbs of host-upgrade.sh on a release directory.
	Script UpgradeScripter
	// Compose runs host-compose.sh of the release in a release directory.
	Compose func(releaseDir string) Composer
	// Rec sends the record of the run and its audit event; nil sends none.
	Rec UpgradeRecorder
	// Chown is os.Lchown: no change of owner follows a link.
	Chown func(path string, uid, gid int) error
	// WebCert is the SHA-256 of the certificate 127.0.0.1:443 shows for a web host, and HubChain the certificates the hub shows on
	// 127.0.0.1:9443. GET and HubSPKI are those of HealthEnv. nil is the real dial.
	WebCert  func(ctx context.Context, host string) ([]byte, error)
	HubChain func(ctx context.Context) ([]*x509.Certificate, error)
	GET      func(ctx context.Context, host string) (int, error)
	HubSPKI  func(ctx context.Context) ([]byte, error)
	// Sleep waits d or returns the error of ctx; nil is the real wait.
	Sleep func(ctx context.Context, d time.Duration) error
	// guardCut is the test seam of a kill inside the guard, and storeLock the lock of adopt.json where flock is not there.
	guardCut  func(step string) error
	storeLock func(context.Context) (func(), error)
}

func (env AdoptWindowEnv) guard() AdoptGuard {
	return AdoptGuard{Paths: env.Guard, Run: env.Run, State: env.store(), uptime: env.Uptime, cut: env.guardCut}
}

func (env AdoptWindowEnv) store() AdoptStore {
	return AdoptStore{Dir: env.Paths.Ops, lock: env.storeLock}
}

func (env AdoptWindowEnv) chown(path string, uid, gid int) error {
	if env.Chown != nil {
		return env.Chown(path, uid, gid)
	}
	return os.Lchown(path, uid, gid)
}

// say writes to the journal, or to root's terminal. What it formats can hold text from a container or a node, so it is cleaned here,
// once for every caller.
func (env AdoptWindowEnv) say(format string, a ...any) {
	if env.Out != nil {
		fmt.Fprintln(env.Out, PrintableLines(fmt.Sprintf(format, a...)))
	}
}

func (env AdoptWindowEnv) sleep(ctx context.Context, d time.Duration) error {
	if env.Sleep != nil {
		return env.Sleep(ctx, d)
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func (env AdoptWindowEnv) sinceBoot() (time.Duration, error) {
	if env.Uptime != nil {
		return env.Uptime()
	}
	return readUptime(uptimeFile)
}

// limited gives every call of env.Run a limit of its own, whatever context a callee passes.
func (env AdoptWindowEnv) limited() AdoptWindowEnv {
	if _, ok := env.Run.(adoptLimited); !ok && env.Run != nil {
		env.Run = adoptLimited{env.Run}
	}
	return env
}

type adoptLimited struct{ run Runner }

func (l adoptLimited) Run(ctx context.Context, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, adoptCallMax)
	defer cancel()
	return l.run.Run(ctx, name, args...)
}

func (l adoptLimited) RunStdin(ctx context.Context, stdin io.Reader, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, adoptCallMax)
	defer cancel()
	return l.run.RunStdin(ctx, stdin, name, args...)
}

// LocalWebCert dials 127.0.0.1:443 with the name of a web host and returns the SHA-256 of the certificate that is shown. No chain is
// checked: what is compared is that the panel shows the same certificate after the conversion as before (8 check 6).
func LocalWebCert(ctx context.Context, host string) ([]byte, error) {
	certs, err := localChain(ctx, "127.0.0.1:443", host)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(certs[0].Raw)
	return sum[:], nil
}

// LocalHubChain dials the hub on 127.0.0.1:9443 and returns the certificates it shows; the caller verifies them against the node CA.
func LocalHubChain(ctx context.Context) ([]*x509.Certificate, error) {
	return localChain(ctx, "127.0.0.1:9443", "")
}

func localChain(ctx context.Context, addr, name string) ([]*x509.Certificate, error) {
	d := tls.Dialer{NetDialer: &net.Dialer{Timeout: 5 * time.Second}, Config: &tls.Config{
		ServerName: name,
		// The chain is judged by the caller, against what this host itself holds: the dial is to this host.
		InsecureSkipVerify: true, //nolint:gosec // see above
		MinVersion:         tls.VersionTLS12,
	}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	c, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, errors.New("hostops: the local TLS dial failed")
	}
	defer c.Close()
	tc, ok := c.(*tls.Conn)
	if !ok || len(tc.ConnectionState().PeerCertificates) == 0 {
		return nil, errors.New("hostops: no certificate was shown")
	}
	return tc.ConnectionState().PeerCertificates, nil
}

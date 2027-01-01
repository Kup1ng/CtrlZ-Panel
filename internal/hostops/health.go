package hostops

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// CheckServices is the end test of `ctrlz upgrade`, `ctrlz rollback` and step 10 of a restore (p7-admin-ops 10.9 item 4 step 6, 9.6 step
// 10): the stack is up and answers. Each of six checks needs one success within Within, and each is tried every Every until it has one:
// a service that is a few seconds behind another is not a failure, one that never comes is.
//
//  1. every service of the stack is healthy (a one-shot service has ended with 0);
//  2. /readyz of api and of admin, asked from inside their containers;
//  3. an HTTPS GET of / on the panel host and the admin host of compose.env, dialled to 127.0.0.1:443 with that name and no certificate
//     check (a liveness check from the host itself; nothing secret is sent), any status below 500;
//  4. the compiler's lease has not expired (a row of the database, read by the psql verb);
//  5. a TLS dial to the hub's port on 127.0.0.1 shows the leaf key the hub pinned, as install reads it.
type HealthEnv struct {
	// Compose answers the verb `health` of host-compose.sh.
	Compose Composer
	// Ready runs the verb `ready` of host-upgrade.sh on the release in use.
	Ready func(ctx context.Context) error
	// Hosts are the panel and the admin host names of compose.env; an empty one is left out.
	Hosts func() (panel, admin string, err error)
	// GET returns the status of GET / on https://127.0.0.1:443 with the given server name; nil is the real dial.
	GET func(ctx context.Context, host string) (int, error)
	// LeaseLive says the compiler's lease is unexpired; the real one asks the database.
	LeaseLive func(ctx context.Context) (bool, error)
	// HubPin is the pinned SPKI hash the hub wrote, HubSPKI the one its leaf shows on 127.0.0.1:9443; nil HubSPKI is the real dial.
	// HubPin takes the context of its own probe, so ProbeTimeout reaches the docker calls behind it (C3-W22R3-2).
	HubPin  func(ctx context.Context) ([]byte, error)
	HubSPKI func(ctx context.Context) ([]byte, error)

	Now   func() time.Time
	Sleep func(time.Duration)
	// ProbeTimeout bounds one call of one check; zero is 10 s. A hub that accepts and never finishes its handshake, or a psql that hangs, would
	// otherwise block the run in the middle of a round, where the deadline is not looked at, and the run would never roll back (C3-SEC-7).
	ProbeTimeout time.Duration
	Within       time.Duration // 120 s
	Every        time.Duration // 5 s
}

// HealthFailure names the checks that never passed.
type HealthFailure struct{ Checks []string }

func (e *HealthFailure) Error() string {
	return "services did not become healthy: " + strings.Join(e.Checks, ", ")
}

// CheckServices runs the checks until each has passed once or Within has gone by.
func CheckServices(ctx context.Context, h HealthEnv) error {
	type check struct {
		name string
		fn   func(context.Context) error
		ok   bool
	}
	checks := []*check{
		{name: "services", fn: h.checkServices},
		{name: "ready", fn: h.Ready},
		{name: "https", fn: h.checkHTTPS},
		{name: "compiler", fn: h.checkLease},
		{name: "hub", fn: h.checkHub},
	}
	deadline := h.Now().Add(h.Within)
	for {
		pending, ran, servicesRan := 0, 0, false
		for i, c := range checks {
			if c.ok {
				continue
			}
			ran++
			servicesRan = servicesRan || i == 0
			pctx, cancel := context.WithTimeout(ctx, h.probeTimeout())
			err := c.fn(pctx)
			cancel()
			if err == nil {
				c.ok = true
			} else {
				pending++
			}
		}
		if pending == 0 {
			if ran == 1 && servicesRan {
				// Only `services` was asked this round and it was read just now: nothing came between it and the end.
				return nil
			}
			// "The containers are healthy at the end" (10.4 step 6): every other check keeps its one success, but the stack is read once
			// more now that all have passed, so a container that was healthy in an early round and died or flapped while the slower checks
			// were pending is seen. A failed last read puts `services` back among the pending checks until the window ends.
			pctx, cancel := context.WithTimeout(ctx, h.probeTimeout())
			err := checks[0].fn(pctx)
			cancel()
			if err == nil {
				return nil
			}
			checks[0].ok = false
			pending = 1
		}
		if ctx.Err() != nil || !h.Now().Before(deadline) {
			// A window that ended on a pending check is not a reason to trust the earlier success of the stack itself: `services` and `ready` are asked once
			// more here, so that a container that died or began restarting after round 1 is named, and a caller that lets a restore close over a failed
			// https, compiler or hub check (`--skip-end-test`) never does so over a stack that is partly down (JR3-SEC-2). A cancelled context asks nothing.
			if ctx.Err() == nil {
				for _, c := range checks[:2] {
					if !c.ok {
						continue
					}
					pctx, cancel := context.WithTimeout(ctx, h.probeTimeout())
					if c.fn(pctx) != nil {
						c.ok = false
					}
					cancel()
				}
			}
			var failed []string
			for _, c := range checks {
				if !c.ok {
					failed = append(failed, c.name)
				}
			}
			return &HealthFailure{Checks: failed}
		}
		h.Sleep(h.Every)
	}
}

// ParseComposeHealth reads `host-compose.sh health`: one line per service, "name state health exit". A running service must be healthy or
// have no check; one that ended must have ended with 0; anything else (restarting, dead, created, a bad line) fails. It returns the
// services that are not good.
func ParseComposeHealth(b []byte) []string {
	var bad []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	seen := 0
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 0 {
			continue
		}
		seen++
		name := f[0]
		if len(f) < 2 {
			bad = append(bad, name)
			continue
		}
		state, health, exit := f[1], "", "0"
		switch len(f) {
		case 3:
			// "name exited 0" has no health word and "name running healthy" has no exit word: the exit code is a number.
			if _, err := strconv.Atoi(f[2]); err == nil {
				exit = f[2]
			} else {
				health = f[2]
			}
		case 4:
			health, exit = f[2], f[3]
		}
		switch state {
		case "running":
			if health != "" && health != "healthy" {
				bad = append(bad, name)
			}
		case "exited":
			if exit != "0" {
				bad = append(bad, name)
			}
		default:
			bad = append(bad, name)
		}
	}
	if seen == 0 {
		return []string{"no service"}
	}
	return bad
}

func (h HealthEnv) checkServices(ctx context.Context) error {
	out, err := h.Compose.Do(ctx, "health")
	if err != nil {
		return err
	}
	if bad := ParseComposeHealth(out); len(bad) > 0 {
		return fmt.Errorf("not healthy: %s", strings.Join(bad, " "))
	}
	return nil
}

func (h HealthEnv) checkHTTPS(ctx context.Context) error {
	panel, admin, err := h.Hosts()
	if err != nil {
		return err
	}
	get := h.GET
	if get == nil {
		get = LocalHTTPSGet
	}
	for _, host := range []string{panel, admin} {
		if host == "" {
			continue
		}
		st, err := get(ctx, host)
		if err != nil {
			return err
		}
		if st >= 500 || st < 100 {
			return fmt.Errorf("status %d", st)
		}
	}
	return nil
}

func (h HealthEnv) checkLease(ctx context.Context) error {
	ok, err := h.LeaseLive(ctx)
	if err != nil {
		return err
	}
	if !ok {
		return errors.New("the compiler's lease has expired")
	}
	return nil
}

func (h HealthEnv) checkHub(ctx context.Context) error {
	pin, err := h.HubPin(ctx)
	if err != nil {
		return err
	}
	dial := h.HubSPKI
	if dial == nil {
		dial = LocalHubSPKI
	}
	got, err := dial(ctx)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, pin) {
		return errors.New("the hub shows a key other than its pin")
	}
	return nil
}

// LocalHTTPSGet asks GET / of the service behind Caddy on this host. The certificate is not checked and the name is only the SNI that picks
// the site: the question is whether the stack answers, not who it is, and nothing secret is sent.
func LocalHTTPSGet(ctx context.Context, host string) (int, error) {
	// The dial and the handshake share one deadline, so a server that accepts and then stalls cannot hold the check (C3-R1-10).
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, InsecureSkipVerify: true}} //nolint:gosec // see the comment above
	c, err := d.DialContext(ctx, "tcp", "127.0.0.1:443")
	if err != nil {
		return 0, err
	}
	defer c.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = c.SetDeadline(dl)
	} else {
		_ = c.SetDeadline(time.Now().Add(15 * time.Second))
	}
	if _, err := fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\nUser-Agent: ctrlz-host\r\n\r\n", host); err != nil {
		return 0, err
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return 0, err
	}
	f := strings.Fields(line)
	if len(f) < 2 || !strings.HasPrefix(f[0], "HTTP/") {
		return 0, errors.New("not an HTTP answer")
	}
	return strconv.Atoi(f[1])
}

// LocalHubSPKI dials the hub's node port on this host and returns the SHA-256 of its leaf key's SubjectPublicKeyInfo, which is what nodes pin.
// The chain is not verified: the pin is the check, made by the caller.
func LocalHubSPKI(ctx context.Context) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	d := tls.Dialer{Config: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: true}} //nolint:gosec // the leaf is compared with the pin by the caller
	c, err := d.DialContext(ctx, "tcp", "127.0.0.1:9443")
	if err != nil {
		return nil, err
	}
	defer c.Close()
	tc, ok := c.(*tls.Conn)
	if !ok {
		return nil, errors.New("not a TLS connection")
	}
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return nil, errors.New("the hub showed no certificate")
	}
	sum := sha256.Sum256(certs[0].RawSubjectPublicKeyInfo)
	return sum[:], nil
}

func (h HealthEnv) probeTimeout() time.Duration {
	if h.ProbeTimeout > 0 {
		return h.ProbeTimeout
	}
	return 10 * time.Second
}

// hubPinOf reads the pin the hub of the release in dir wrote, bounded like every probe of the end test: a docker that hangs must not keep
// the run from reaching its deadline, and with it the rollback that follows (C3-W22R3-2).
func (e UpgradeEnv) hubPinOf(ctx context.Context, dir string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, e.Health.probeTimeout())
	defer cancel()
	return e.HubPin(ctx, dir)
}

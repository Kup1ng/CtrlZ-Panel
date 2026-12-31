package deploy

import (
	"context"
	"errors"
	"strings"
	"testing"
)

const (
	hubToken     = `Error response from daemon: Get "https://registry-1.docker.io/v2/library/caddy/manifests/sha256:ab": unauthorized: incorrect username or password`
	hubLockout   = `docker: Error response from daemon: Get "https://registry-1.docker.io/v2/library/caddy/manifests/sha256:ab": toomanyrequests: too many failed login attempts for username or IP address`
	hubRateLimit = `Error response from daemon: toomanyrequests: You have reached your unauthenticated pull rate limit`
)

// TestRegistryTransientJudgesTheAnswers: the answers of 2026-12-16 (Docker Hub's token service failing an
// anonymous pull) are retried, together with the network errors; a missing or forbidden image and the real rate
// limit are not, and neither is an error that already went through the retry.
func TestRegistryTransientJudgesTheAnswers(t *testing.T) {
	for _, tc := range []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"a timeout", errors.New(`Error response from daemon: Get "https://registry-1.docker.io/v2/": net/http: TLS handshake timeout`), true},
		{"a 5xx", errors.New(`Error response from daemon: received unexpected HTTP status: 503 Service Unavailable`), true},
		{"the token service failing", errors.New(hubToken), true},
		{"the lockout of failed logins", errors.New(hubLockout), true},
		{"the real rate limit", errors.New(hubRateLimit), false},
		{"another unauthorized", errors.New(`Error response from daemon: Get "https://registry-1.docker.io/v2/": unauthorized: authentication required`), false},
		{"pull access denied", errors.New(`Error response from daemon: pull access denied for x, repository does not exist`), false},
		{"manifest unknown", errors.New(`Error response from daemon: manifest unknown`), false},
		{"not the daemon", errors.New(`no route to host`), false},
		{"already retried", errPullGaveUp, false},
	} {
		if got := RegistryTransient(tc.err); got != tc.want {
			t.Errorf("%s: RegistryTransient = %v, want %v", tc.name, got, tc.want)
		}
	}
}

// pullScript answers `docker pull` from a list of outputs (a failure for each but the last empty one) and
// `image inspect` from have; it records what it was asked and how many waits were made.
type pullScript struct {
	have  bool
	pulls []string
	calls []string
	waits []int
}

func (p *pullScript) run(_ context.Context, args ...string) (string, error) {
	p.calls = append(p.calls, args[0])
	switch args[0] {
	case "image":
		if p.have {
			return "sha256:x", nil
		}
		return "", errors.New("exit status 1")
	case "pull":
		out := p.pulls[0]
		if len(p.pulls) > 1 {
			p.pulls = p.pulls[1:]
		}
		if out == "" {
			return "", nil
		}
		return out, errors.New("exit status 1")
	}
	return "", nil
}

func (p *pullScript) wait(_ context.Context, n int) bool {
	p.waits = append(p.waits, n)
	return true
}

// TestEnsureImageRetriesTheRegistryAndOnlyTheRegistry: a local image costs the inspect alone; a pull that Docker
// Hub fails twice and then serves is made; a pull the retry cannot clear is tried pullAttempts times and then
// reports that it gave up (so the caller does not retry the whole start); a missing image is tried once.
func TestEnsureImageRetriesTheRegistryAndOnlyTheRegistry(t *testing.T) {
	ctx := context.Background()
	ref := Image("CADDY_IMAGE")

	p := &pullScript{have: true}
	if err := ensureImage(ctx, p.run, ref, p.wait); err != nil || strings.Join(p.calls, ",") != "image" {
		t.Errorf("the image was here: err %v, calls %v", err, p.calls)
	}

	p = &pullScript{pulls: []string{hubToken, hubLockout, ""}}
	if err := ensureImage(ctx, p.run, ref, p.wait); err != nil || len(p.waits) != 2 {
		t.Errorf("two bad answers then a pull: err %v, waits %v", err, p.waits)
	}

	p = &pullScript{pulls: []string{hubToken}}
	err := ensureImage(ctx, p.run, ref, p.wait)
	if err == nil || len(p.waits) != pullAttempts-1 || !errors.Is(err, errPullGaveUp) || RegistryTransient(err) {
		t.Errorf("a registry that never answered: err %v, waits %v", err, p.waits)
	}

	p = &pullScript{pulls: []string{`Error response from daemon: pull access denied for x`}}
	if err := ensureImage(ctx, p.run, ref, p.wait); err == nil || len(p.waits) != 0 {
		t.Errorf("a missing image was retried or accepted: err %v, waits %v", err, p.waits)
	}

	p = &pullScript{pulls: []string{hubRateLimit}}
	if err := ensureImage(ctx, p.run, ref, p.wait); err == nil || len(p.waits) != 0 {
		t.Errorf("the real rate limit was retried or accepted: err %v, waits %v", err, p.waits)
	}

	mustPanic(t, "an image that is not pinned", func() { _ = ensureImage(ctx, p.run, "alpine:3.20", p.wait) })
}

// A retry that the context ends stops at once.
func TestPullStopsWhenTheContextEnds(t *testing.T) {
	p := &pullScript{pulls: []string{hubToken}}
	_, err := pullImage(context.Background(), p.run, "x", func(context.Context, int) bool { return false })
	if err == nil || !errors.Is(err, errPullGaveUp) || len(p.calls) != 1 {
		t.Errorf("err %v, calls %v", err, p.calls)
	}
}

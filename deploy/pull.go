package deploy

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"
)

// This file holds how a test run brings an image onto the machine. Every container test of the repository pulls
// from Docker Hub, with no login, on a hosted runner whose address is shared with other jobs. On 2026-12-16 Docker
// Hub's token service answered such pulls with "unauthorized: incorrect username or password" and "toomanyrequests:
// too many failed login attempts" for about a minute, twice (D84 runs 49894067581 and 49900441271): ten shards of
// one run never started a container, and the run said nothing about the code under test. An anonymous client has
// no password to be wrong, so those two answers are the service failing and a new try clears them; the harness of
// testpg had a retry for network errors only, and testvalkey, the reaper pin and `docker run` of the lint tests had
// none. One place now does the pull, with the retry, and every starter goes through it.

const (
	// pullAttempts tries in all, waiting n*pullStep after the n-th failure: 10+20+30+40 s, which outlasts the
	// minute the outage above took without making a real failure slow to report.
	pullAttempts = 5
	pullStep     = 10 * time.Second
)

// errPullGaveUp marks an error that already went through the retry, so a caller that retries the whole start
// (testpg.StartWithArgs) does not multiply the waits.
var errPullGaveUp = errors.New("deploy: the registry kept failing")

// RegistryTransient reports whether err is the registry failing the daemon in a way a new try can clear: a
// timeout, a reset connection, a 5xx answer, or Docker Hub's anonymous token service refusing (see above). The
// daemon words these as `Get "https://...": <network error>` after "Error response from daemon:". A missing or
// forbidden image ("pull access denied", "manifest unknown", any other "unauthorized") and the real pull rate
// limit ("toomanyrequests: You have reached your pull rate limit", which lasts hours) do not match: repeating
// those would hide a real failure behind minutes of waiting.
func RegistryTransient(err error) bool {
	if err == nil || errors.Is(err, errPullGaveUp) {
		return false
	}
	return registryTransientText(err.Error())
}

// registryTransientText is RegistryTransient on the text docker printed. pullImage judges the whole output and
// not the error line a caller quotes, which firstLine cuts at 200 characters, in the middle of this very answer.
func registryTransientText(m string) bool {
	tokenFlake := strings.Contains(m, "unauthorized: incorrect username or password") ||
		strings.Contains(m, "too many failed login attempts")
	if !tokenFlake && (strings.Contains(m, "pull access denied") || strings.Contains(m, "manifest unknown") ||
		strings.Contains(m, "unauthorized") || strings.Contains(m, "toomanyrequests")) {
		return false
	}
	i := strings.Index(m, "Error response from daemon: ")
	if i < 0 {
		return false
	}
	rest := m[i+len("Error response from daemon: "):]
	return strings.HasPrefix(rest, `Get "https://`) || strings.HasPrefix(rest, `Head "https://`) ||
		strings.Contains(rest, "received unexpected HTTP status: 5")
}

// pullWait waits for the n-th retry, and reports false when ctx ended first. A function and not a variable
// (rule: no package-level mutable state); the tests give pullImage their own.
func pullWait(ctx context.Context, n int) bool {
	t := time.NewTimer(time.Duration(n) * pullStep)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// pullImage runs `docker pull ref` until it works, the answer is not one a new try can clear, or the tries are
// used. It returns the output of the last try.
func pullImage(ctx context.Context, run dockerCmd, ref string, wait func(context.Context, int) bool) (string, error) {
	for try := 1; ; try++ {
		out, err := run(ctx, "pull", "--quiet", ref)
		if err == nil {
			return out, nil
		}
		if !registryTransientText(out) {
			return out, err
		}
		if try >= pullAttempts || !wait(ctx, try) {
			return out, fmt.Errorf("%w after %d tries: %w", errPullGaveUp, try, err)
		}
	}
}

// EnsureImage makes the pinned image ref (tag@sha256) present on the machine before a harness hands it to
// testcontainers or to `docker run`, which would pull it once and fail on the first bad answer. An image that is
// already here costs one `docker image inspect`.
func EnsureImage(ctx context.Context, ref string) error {
	return ensureImage(ctx, realDocker, ref, pullWait)
}

func ensureImage(ctx context.Context, run dockerCmd, ref string, wait func(context.Context, int) bool) error {
	if !pinned.MatchString(ref) {
		panic("deploy: EnsureImage needs an image pinned by tag and sha256 digest")
	}
	if _, err := run(ctx, "image", "inspect", "--format", "{{.Id}}", ref); err == nil {
		return nil
	}
	if out, err := pullImage(ctx, run, ref, wait); err != nil {
		return fmt.Errorf("deploy: the image %s is not on this machine and could not be pulled: %w (%s)", ref, err, firstLine(out))
	}
	return nil
}

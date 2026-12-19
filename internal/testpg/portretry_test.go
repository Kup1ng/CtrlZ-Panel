package testpg

import (
	"errors"
	"fmt"
	"testing"
)

// The message Docker gives on Windows (seen in three CI runs) and the one it gives
// on Linux must both read as a taken port, and nothing else may: a retry that also
// swallowed a missing image would hide a real failure for five attempts.
func TestPortTaken(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New("failed to bind host port 0.0.0.0:60680/tcp: address already in use"), true},
		{fmt.Errorf("start container: %w", errors.New("Bind for 0.0.0.0:5000 failed: port is already allocated")), true},
		{errors.New("pull access denied for postgres"), false},
		{errors.New("context deadline exceeded"), false},
	} {
		if got := PortTaken(tc.err); got != tc.want {
			t.Errorf("PortTaken(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

// A registry that cannot be reached is retried; an image that is missing, forbidden or rate limited is not,
// and neither is any error that does not come from the daemon's registry call.
func TestRegistryTransient(t *testing.T) {
	for _, tc := range []struct {
		err  error
		want bool
	}{
		{nil, false},
		{errors.New(`start container: run postgres: generic container: create container: Error response from daemon: Get "https://registry-1.docker.io/v2/library/postgres/manifests/sha256:ab": Get "https://auth.docker.io/token?scope=x": net/http: TLS handshake timeout`), true},
		{errors.New(`Error response from daemon: Head "https://registry-1.docker.io/v2/x": EOF`), true},
		{errors.New(`Error response from daemon: received unexpected HTTP status: 503 Service Unavailable`), true},
		{errors.New(`Error response from daemon: pull access denied for postgres, repository does not exist`), false},
		{errors.New(`Error response from daemon: Get "https://registry-1.docker.io/v2/": unauthorized: incorrect credentials`), false},
		{errors.New(`Error response from daemon: toomanyrequests: You have reached your pull rate limit`), false},
		// Docker Hub's token service failing an anonymous pull (2026-12-16): no login was sent, so none can be wrong.
		{errors.New(`Error response from daemon: Get "https://registry-1.docker.io/v2/library/postgres/manifests/sha256:ab": unauthorized: incorrect username or password`), true},
		{errors.New(`Error response from daemon: Get "https://registry-1.docker.io/v2/library/postgres/manifests/sha256:ab": toomanyrequests: too many failed login attempts for username or IP address`), true},
		{errors.New(`Error response from daemon: manifest unknown`), false},
		{errors.New(`context deadline exceeded`), false},
		{errors.New(`failed to bind host port: address already in use`), false},
	} {
		if got := RegistryTransient(tc.err); got != tc.want {
			t.Errorf("RegistryTransient(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

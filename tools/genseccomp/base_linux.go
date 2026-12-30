package main

import "github.com/moby/profiles/seccomp"

// baseProfile is moby's default profile at the version go.mod pins, the one of the docker-ce in the release (p6-ops 9.1, 9.5).
func baseProfile() (*seccomp.Seccomp, error) {
	return seccomp.DefaultProfile(), nil
}

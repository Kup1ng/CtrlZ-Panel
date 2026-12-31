package deploy

// The seccomp profile of the Compose services is generated from moby's default profile (p6-ops 9.5). Linux only: DefaultProfile is.
//
//go:generate go run ../tools/genseccomp -out compose/seccomp.json

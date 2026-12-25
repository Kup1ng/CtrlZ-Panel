//go:build ctrlz_lab

package trust

// Lab is true in a lab build, which accepts the lab test root (p6-ops 11.6). The file exists only
// with the tag, so a release binary carries no way to turn it on.
const Lab = true

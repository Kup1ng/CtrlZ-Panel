//go:build !linux

package hubingest

// freeFraction is 1 where the hub does not run: the production hub is a Linux container, and a development machine has no quota to hold.
func freeFraction(string) float64 { return 1 }

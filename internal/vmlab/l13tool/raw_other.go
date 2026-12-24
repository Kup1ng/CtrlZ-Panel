//go:build !linux

package main

import "errors"

// openRaw: only the lab's Linux host sends spoofed packets; a development machine builds and tests the rest.
func openRaw() (sender, error) {
	return nil, errors.New("spoofed packets are sent from the lab's Linux host only")
}

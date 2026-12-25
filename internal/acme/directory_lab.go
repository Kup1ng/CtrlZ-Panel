//go:build ctrlz_lab

package acme

import "os"

// labDirectory is the directory URL of the lab's test CA (Pebble), read from CTRLZ_LAB_ACME_DIRECTORY. It replaces the
// directory of every preset, so the three accounts of the lab all talk to Pebble. This file is built only with the
// ctrlz_lab tag.
func labDirectory() string { return os.Getenv("CTRLZ_LAB_ACME_DIRECTORY") }

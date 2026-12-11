//go:build !ctrlz_lab

package acme

// labDirectory is where a lab build points every CA at Pebble. Nothing in a release binary: a CA is a compiled-in preset
// (p6-ops 5.1) and the name of the variable the lab file reads is not compiled in.
func labDirectory() string { return "" }

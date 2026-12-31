// Package growth holds the tests of T-378, the growth path proof of p6-ops 9.10, and nothing else: the package has no
// code of its own. The document they prove is docs/growth-path.md, and a test here reads it, so a sentence of the document
// that stops being true fails the build instead of rotting.
//
// It sits under internal/store because the proofs open Postgres connections of their own (a TLS handshake with a
// certificate check, a standby), and only the store, the migration runner and the test harness may import pgx.
package growth

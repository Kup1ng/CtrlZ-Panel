// Package tracetest holds the no-trace test of Delete Account (T-314, docs/specs/p5-analytics.md 7.4 and 11.4). It has no code of its
// own: the test spans the compiler, the worker's account job and janitor, the pruning job, Postgres and ClickHouse, so it lives in a
// package that imports all of them and that nothing imports. Its test files start a Postgres and a ClickHouse container and run on
// GitHub only (owner decision D69).
package tracetest

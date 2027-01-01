// Package rules holds what the catalogue worker decides and the admin API has to report in the same words: the closed lists of codes a failed build,
// import or request can end with, and the rows-only parts of the restore rules of p6-catalog 6.5.
//
// The two sides are different processes with different database roles. While each kept its own copy, the page got "build_failed" for every failed
// version, never heard of an owed restore and could not say which sources a restore would put back. The package imports the store and nothing of the
// worker, so the API can use it without linking the fetcher and the builder.
package rules

import (
	"encoding/json"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The codes a catalogue request ends with (catalog_requests.error_code). RequestInterrupted is written by the store for a request a worker left
// running when it stopped.
const (
	RequestNothingToRestore = "nothing_to_restore"
	RequestRevisionState    = "revision_state"
	RequestBuildFailed      = "build_failed"
	RequestBaseMissing      = "base_missing"
	RequestFilesMissing     = "files_missing"
	RequestBadRequest       = "bad_request"
	RequestInternal         = "internal"
	RequestInterrupted      = "interrupted"
)

// The codes of why a version is `failed` (status.failed.error). The first three are written to the version's report by the worker; a refusal of
// the gate writes no word of its own, and a compensation keeps the report of the release it undid, so the last two are read from the row.
const (
	BuildCrashed     = "crashed"
	BuildError       = "build_error"
	BuildTimeout     = "build_timeout"
	BuildGateRefused = "gate_refused"
	BuildNodeRefused = "node_refused"
)

// The codes of catalog_sources.last_error: why a fetch or an import failed, or the first reason a revision waits for a person.
const (
	SourceUnreachable  = "unreachable"
	SourceRefused      = "refused"
	SourceTooLarge     = "too_large"
	SourceBadFile      = "bad_file"
	SourceImportFailed = "import_failed"
	SourceNoSpace      = "no_space"
	SourceClockWrong   = "clock_wrong"
	SourceEmpty        = "empty"

	HoldSize       = "size"
	HoldChurn      = "churn"
	HoldParseRate  = "parse_rate"
	HoldRange      = "range"
	HoldLicence    = "licence"
	HoldUncompared = "uncompared"
	HoldCoverage   = "coverage"
	HoldBase       = "base"
)

// RequestCodes, BuildCodes and SourceCodes are the closed lists. The console has a sentence in every language for each code of each list and for
// no other (TestTheConsoleHasAWordForEveryCatalogueCode). Each call makes a new list: a package-level slice is state any caller could change
// (internal/lint TestNoPackageLevelMutableState).
func RequestCodes() []string {
	return []string{RequestNothingToRestore, RequestRevisionState, RequestBuildFailed, RequestBaseMissing, RequestFilesMissing, RequestBadRequest,
		RequestInternal, RequestInterrupted}
}

// BuildCodes: see RequestCodes.
func BuildCodes() []string {
	return []string{BuildCrashed, BuildError, BuildTimeout, BuildGateRefused, BuildNodeRefused}
}

// SourceCodes: see RequestCodes.
func SourceCodes() []string {
	return []string{SourceUnreachable, SourceRefused, SourceTooLarge, SourceBadFile, SourceImportFailed, SourceNoSpace, SourceClockWrong,
		SourceEmpty, HoldSize, HoldChurn, HoldParseRate, HoldRange, HoldLicence, HoldUncompared, HoldCoverage, HoldBase}
}

// BuildCode says why a `failed` version failed, from its row. A word in the report that is not in the list reads as `build_error`, so the page is
// never given a code it has no sentence for.
func BuildCode(v store.CatalogVersion) string {
	var r struct {
		Crashed bool   `json:"crashed"`
		Error   string `json:"error"`
	}
	// A report that does not parse says nothing, and the row's own columns then decide.
	_ = json.Unmarshal(v.Report, &r)
	switch {
	case r.Crashed:
		return BuildCrashed
	case r.Error == BuildTimeout:
		return BuildTimeout
	case r.Error != "":
		return BuildError
	case v.ReleasedAt != nil:
		// Only a compensation makes a released version `failed`: the nodes did not take it.
		return BuildNodeRefused
	}
	return BuildGateRefused
}

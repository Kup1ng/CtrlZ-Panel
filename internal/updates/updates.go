// Package updates holds the seam between the update machinery of OPS (the scheduler, the inbox,
// signing, status and alerts: p6-ops 6) and the classes that supply content, of which CAT's
// catalogue and GeoIP are the first (p6-ops 6.4, p6-catalog 6.1).
//
// Only the interface files are here. They are merged first so that CAT can write its importers
// against a stable shape while OPS builds the worker side (O3b). The Importer is the one thing a
// class gives the machinery, and Publisher is the one thing the machinery gives back, for the
// kinds whose signed manifest CAT's data decides.
package updates

import (
	"context"
	"io/fs"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// Kind names a bundle kind (SC 13): the same enum the manifests carry, so a class and a
// manifest cannot disagree about it.
type Kind = signv1.Kind

// Manifest is the verified manifest of a bundle. An importer reads it and never writes it.
type Manifest = signv1.Manifest

// Origin says how the content reached the panel. The online fetch of a class and an offline
// bundle go through the same importer (p6-ops 6.3), so a file that arrives by hand passes every
// check an online one does; the origin only decides what is written beside the result.
type Origin string

// The values match the `origin` column of `bundles` (p6-ops 3.2 item 3) for the three ways in,
// and add the online fetch, which has no bundle row.
const (
	// OriginOnline is the class's own fetch function. The manifest passed to Import is nil.
	OriginOnline Origin = "online"
	// OriginUpload is a file put in the inbox by the admin's page.
	OriginUpload Origin = "upload"
	// OriginCLI is a file put in the inbox by `ctrlz bundle import`.
	OriginCLI Origin = "cli"
	// OriginMirror is a file the release mirror's fetch put in the inbox.
	OriginMirror Origin = "mirror"
)

// Valid says o is one of the four.
func (o Origin) Valid() bool {
	switch o {
	case OriginOnline, OriginUpload, OriginCLI, OriginMirror:
		return true
	}
	return false
}

// Importer is what a data class registers (p6-ops 6.4).
type Importer interface {
	// Kind is the kind the importer serves. The scheduler routes by it.
	Kind() Kind

	// Import takes one directory of files: exactly what the class's online fetch function
	// writes, or the files of a bundle (p6-ops 6.3). files is rooted at that directory. m is nil
	// on the online path and the verified manifest of a bundle otherwise. An importer that
	// finds nothing to apply answers Unchanged, which the engine records as nothing; content it already holds as the active one
	// (a bundle offered again after the engine's own rows failed) is answered Activated with that version, which is how the engine
	// finishes those rows. A failure that the content caused is a Failed
	// Result with a code, and the error return is for what the machinery itself cannot
	// continue after (a cancelled context, a store that is down).
	Import(ctx context.Context, files fs.FS, m *Manifest, origin Origin) (Result, error)

	// Rollback goes back to the previous version of the class. OPS 6.2 item 5 hands the admin's
	// `:rollback` of filters, services and geoip to it, and nothing else publishes for it.
	Rollback(ctx context.Context) (Result, error)
}

// FetchFunc is the online half of a class (p6-ops 6.4, p6-catalog 6.1): it fetches the class's
// content through g and writes into dir exactly the files its Importer reads, and nothing else.
// A source that failed is recorded in the directory by the class; an error return is for a run
// that cannot continue, and an *fetch.Error keeps its code, so the scheduler stores it as it is.
// The class's own state (the validators of its last bodies) is not an argument: CAT registers a
// closure over its store, so the scheduler's registration does not change when a class needs more.
type FetchFunc func(ctx context.Context, g fetch.Getter, dir string) error

// Publisher is the function `updates.Publish` of p6-ops 6.4, as an interface, so CAT's tests give
// it a fake. For geoip, CAT's importer calls it with the directory of `country.mmdb` and
// `asn.mmdb`; the implementation writes the manifest, signs it with `catalog_key` and makes it
// the active version of the kind, and answers that version.
//
// m is nil inside an online run whose Date rule has passed, the bundle's manifest inside an
// import, and an empty one (a non-nil *Manifest with no fields set) after a rollback and in a
// repeat: p6-ops 4.3 takes the version from that, so a wrong panel clock never enters one.
type Publisher interface {
	Publish(ctx context.Context, kind Kind, dir string, m *Manifest) (version uint64, err error)
}

// PublishFunc adapts a function to Publisher.
type PublishFunc func(ctx context.Context, kind Kind, dir string, m *Manifest) (uint64, error)

// Publish calls f.
func (f PublishFunc) Publish(ctx context.Context, kind Kind, dir string, m *Manifest) (uint64, error) {
	return f(ctx, kind, dir, m)
}

// Stepper is a class's own work on the engine's beat, under the lease `updates` (p6-catalog 6.1: the admin's requests answered within a pass, the
// hourly step). It is optional and separate from Importer because it is not an import: no bundle, no class row. An error is logged by stage and does
// not stop the other steps of the pass.
type Stepper interface {
	Step(ctx context.Context) error
}

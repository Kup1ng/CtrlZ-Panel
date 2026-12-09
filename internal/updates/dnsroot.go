package updates

import (
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// The local root zone on the panel (p6-ops 8.2, T-026, R32). Three things register in New when Config.RootAnchors is set, and they are the
// whole of what the dnsroot class needs from this package: the fetch of the zone, the importer that proves it and publishes it, and the
// check that lets the worker sign the active zone again (6.2 item 9). Everything about what a good zone is lives in shared/rootzone, which
// the node runs too, so the two sides cannot disagree; this file decides only what the panel does with the answer.

// dnsrootURL is the one source of the class (6.1). The fetch client's list for ClassRoot holds its host and nothing else.
const dnsrootURL = "https://www.internic.net/domain/root.zone"

// dnsrootFile is the one file of a dnsroot bundle (SC 13, manifest.CheckNodeFiles).
const dnsrootFile = "root.zone"

// dnsrootFetch is the online half of the class (6.4): it writes the zone as received into dir, and nothing else. It does not prove it and
// keeps no validator: the importer proves every zone it is given, and a conditional fetch that answered "not modified" after a refused
// zone would leave a class that failed looking like one that succeeded. A zone is 2.5 MB twice a day.
func (e *Engine) dnsrootFetch(ctx context.Context, g fetch.Getter, dir string) error {
	root, err := openRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	f, err := createIn(root, ".", dnsrootFile)
	if err != nil {
		return err
	}
	// The cap is the one Check applies (8 MiB), so a body that Check would refuse as too large is never written whole.
	_, err = g.Get(ctx, fetch.Request{URL: dnsrootURL, MaxBytes: rootzone.MaxBytes}, f)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return err
}

// dnsrootImporter is the Importer of the dnsroot kind. It is a type of its own and not a method set of Engine, so that Engine does not
// itself satisfy Importer (its Publish already satisfies Publisher, and the two must not be mistaken for each other).
type dnsrootImporter struct{ e *Engine }

func (dnsrootImporter) Kind() Kind { return signv1.Kind_KIND_DNSROOT }

// Rollback refuses: a node keeps the previous zone file by itself (6.1), and the engine hands `:rollback` only to filters, services and
// geoip (6.2 item 5), so this is never asked of a correct caller.
func (dnsrootImporter) Rollback(context.Context) (Result, error) {
	return Failed(CodeKindRefused), nil
}

// Import is 8.2 for one directory that holds root.zone. A fetched zone must also have dates that hold (no signature that expires within
// two days: a source that serves an old zone is a stale source and not a new zone); an uploaded one is held to the signatures but not to
// the clock, because an old zone is the point of an offline file in a cut. Both must be above the installed serial. The zone that nodes
// get is the canonical rewrite of what was proven and never the received bytes, as on the node (8.3).
func (i dnsrootImporter) Import(ctx context.Context, files fs.FS, m *Manifest, origin Origin) (Result, error) {
	e := i.e
	zone, ok := readZone(files)
	if !ok {
		return Failed(CodeBadFile), nil
	}
	have, serial, version, err := e.installedRoot(ctx)
	if err != nil {
		return Result{}, err
	}
	res, err := rootzone.Check(zone, rootzone.Options{
		Anchors: e.cfg.RootAnchors, Now: e.now(), Dates: origin == OriginOnline,
		// EqualOK lets the same zone through Check so that it can be told from an older one: an equal serial is the zone the panel
		// holds already, an older one is refused.
		HaveSerial: have, Serial: serial, EqualOK: true,
	})
	if err != nil {
		e.log.Warn("root zone refused", logattr.Enum("code", zoneCode(err)))
		return Failed(zoneCode(err)), nil
	}
	if have && res.Serial == serial {
		// What the panel holds, proven again. 6.4: content already held as the active one is answered Activated with its version, which
		// is how the engine finishes rows that failed after Publish committed; a changed zone is never Unchanged.
		return Activated(version), nil
	}
	if len(res.Canonical) > rootzone.MaxBytes {
		// The canonical form is a little larger than most inputs. A zone that does not fit the cap the node applies is no zone to publish.
		return Failed(CodeZoneInvalid), nil
	}
	v, err := e.publishZone(ctx, res.Canonical, origin, m)
	switch {
	case err == nil:
		return Activated(v), nil
	case errors.Is(err, ErrPublishRefused), errors.Is(err, ErrNoCatalogKey):
		// What the machine says no to, not what it cannot do: a catalog key the root does not name, a root that cannot be read. The class
		// shows a failure and the alert says which class; a store or a disk that fails is the engine's own error and is not recorded here.
		return Failed(CodeImportFailed), nil
	}
	return Result{}, err
}

// publishZone writes the proven zone into a staging directory and has Publish sign it. An online run passes no manifest, so the clock the
// Date rule has just proven may name the version; an import passes the bundle's manifest (or an empty one), and its version is the
// highest plus 1 (4.3).
func (e *Engine) publishZone(ctx context.Context, canonical []byte, origin Origin, m *Manifest) (uint64, error) {
	br, err := openRoot(e.cfg.BundlesDir)
	if err != nil {
		return 0, err
	}
	defer br.Close()
	stg, err := newStaging(br, "root-")
	if err != nil {
		return 0, err
	}
	defer removeAll(br, stg)
	f, err := createIn(br, stg, dnsrootFile)
	if err != nil {
		return 0, err
	}
	_, err = f.Write(canonical)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return 0, err
	}
	pm := m
	switch {
	case origin == OriginOnline:
		pm = nil
	case pm == nil:
		pm = &Manifest{}
	}
	return e.Publish(ctx, signv1.Kind_KIND_DNSROOT, filepath.Join(e.cfg.BundlesDir, filepath.FromSlash(stg)), pm)
}

// readZone reads root.zone from the directory an importer is given, at most one byte over the cap, so Check refuses it by size and not by
// a truncated read.
func readZone(files fs.FS) ([]byte, bool) {
	f, err := files.Open(dnsrootFile)
	if err != nil {
		return nil, false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return nil, false
	}
	b, err := io.ReadAll(io.LimitReader(f, rootzone.MaxBytes+1))
	return b, err == nil
}

// installedRoot is the serial of the active dnsroot row, and its version. The serial is the row's tag (Publish writes it, 8.2); a row
// with no readable tag says nothing about the serial, and then no serial rule applies, because the alternative is to refuse every zone
// for a row that an older build left.
func (e *Engine) installedRoot(ctx context.Context) (have bool, serial uint32, version uint64, err error) {
	err = e.db.Do(ctx, func(tx Tx) error {
		have = false
		rows, err := tx.BundlesOfKind(KindName(signv1.Kind_KIND_DNSROOT), 8)
		if err != nil {
			return blinkRead(err)
		}
		for _, b := range rows {
			if b.State != "active" || b.Version <= 0 {
				continue
			}
			version = uint64(b.Version)
			if n, perr := strconv.ParseUint(b.Tag, 10, 32); perr == nil {
				have, serial = true, uint32(n)
			}
		}
		return nil
	})
	return have, serial, version, err
}

// zoneCode maps a refusal of rootzone.Check to a code of 6.6. A serial that is not above the installed one, or signatures too close to
// their end, say the source is old: not_fresh. Everything else says the zone is no valid root zone: zone_invalid.
func zoneCode(err error) Code {
	var re *rootzone.Error
	if errors.As(err, &re) && (re.Code == rootzone.CodeSerial || re.Code == rootzone.CodeDate) {
		return CodeNotFresh
	}
	return CodeZoneInvalid
}

// dnsrootResign is the check of 6.2 item 9 for dnsroot: the active zone is signed again only if it still passes 8.2 without the date and
// the serial rules (a zone that is old is the point of a cut), so a root zone that does not prove is never given a new signature.
func (e *Engine) dnsrootResign(_ context.Context, _ Kind, dir string) error {
	root, err := openRoot(dir)
	if err != nil {
		return err
	}
	defer root.Close()
	zone, err := readSmall(root, dnsrootFile, rootzone.MaxBytes)
	if err != nil {
		return err
	}
	_, err = rootzone.Check(zone, rootzone.Options{Anchors: e.cfg.RootAnchors, Now: e.now()})
	return err
}

// dnsrootTag is the tag of a published dnsroot manifest: the SOA serial of the zone staged under stg, which Publish is about to sign
// (8.2). It runs the proof on the staged copy, so a tag is never the serial of bytes other than those the manifest lists. Publish
// calls it for dnsroot only while the engine holds anchors; with none (a test that publishes bare files) the tag stays empty.
func (e *Engine) dnsrootTag(br *os.Root, stg string) (string, error) {
	zone, err := readSmall(br, stg+"/"+dnsrootFile, rootzone.MaxBytes)
	if err != nil {
		return "", err
	}
	res, err := rootzone.Check(zone, rootzone.Options{Anchors: e.cfg.RootAnchors, Now: e.now()})
	if err != nil {
		return "", errors.Join(ErrPublishRefused, err)
	}
	return strconv.FormatUint(uint64(res.Serial), 10), nil
}

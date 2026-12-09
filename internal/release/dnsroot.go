package release

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/rootzone"
)

// DNSRootOptions are the inputs of BuildDNSRoot.
type DNSRootOptions struct {
	// Zone is the root zone file as the fetch of the `dnsroot` input wrote it.
	Zone string
	// Anchors is root.ds or root.key text, normally the one in the dns-root-data package of the unbound bundle
	// (AnchorsFromDeb), so the zone is proven against the key the nodes themselves hold.
	Anchors []byte
	// Out is the bundle directory to create.
	Out string
	// Now is the clock, unix seconds; Highest the highest dnsroot version known; MinVersion the lowest a
	// rollback may reach (0 means the version itself).
	Now        int64
	Highest    uint64
	MinVersion uint64
	// RequireTag is the key tag the anchors must hold; 0 means RootKeyTag. Only a test sets it, because a test
	// zone cannot be signed by the real root key.
	RequireTag uint16
}

// AnchorsFromDeb reads root.ds out of a dns-root-data package.
func AnchorsFromDeb(path string) ([]byte, error) {
	return debEntry(path, "data.tar", rootDSPath, maxSmallFile)
}

// BuildDNSRoot proves the zone with shared/rootzone (ZONEMD, DNSSEC signatures to the anchors, dates with the
// 2-day margin, p6-ops 8.2) and only then writes the bundle: one file, root.zone, tagged with the SOA serial.
// A build machine that fetched a zone that does not prove therefore builds nothing. The owner signs the
// unsigned manifest with `catalog_offline`.
func BuildDNSRoot(o DNSRootOptions) (*signv1.Manifest, *rootzone.Result, error) {
	if o.Zone == "" || o.Out == "" {
		return nil, nil, errors.New("release: a zone and an output directory are required")
	}
	anchors, err := rootzone.ParseAnchors(o.Anchors)
	if err != nil {
		return nil, nil, err
	}
	if o.RequireTag == 0 {
		// Every anchor must be a root KSK, not just one: rootzone.Check trusts all it is given.
		if err := checkRootAnchors(anchors, rootKSKs()); err != nil {
			return nil, nil, err
		}
	} else if !rootzone.HasTag(anchors, o.RequireTag) {
		return nil, nil, fmt.Errorf("release: the anchors hold no key of tag %d", o.RequireTag)
	}
	zone, err := readCapped(o.Zone, rootzone.MaxBytes)
	if err != nil {
		return nil, nil, err
	}
	res, err := rootzone.Check(zone, rootzone.Options{Anchors: anchors, Now: time.Unix(o.Now, 0), Dates: true})
	if err != nil {
		return nil, nil, err
	}
	version := NextVersion(o.Now, o.Highest)
	min := o.MinVersion
	if min == 0 {
		min = version
	}
	p := Params{
		Kind: signv1.Kind_KIND_DNSROOT, Version: version, MinVersion: min,
		CreatedAt: o.Now, ExpiresAt: ExpiryFor(signv1.Kind_KIND_DNSROOT, o.Now),
		Tag: fmt.Sprint(res.Serial),
	}
	m, err := BuildDir(o.Out, p, []Input{{Path: "root.zone", Src: filepath.Clean(o.Zone)}})
	if err != nil {
		return nil, nil, err
	}
	// The zone was read twice (once to prove it, once to copy it). Hold the copy to the proven bytes, so a file
	// replaced between the two reads cannot ship unchecked.
	if sum := sha256.Sum256(zone); len(m.Files) != 1 || !bytes.Equal(m.Files[0].Sha256, sum[:]) {
		_ = os.RemoveAll(o.Out)
		_ = os.Remove(UnsignedPath(o.Out))
		return nil, nil, errors.New("release: the zone changed while it was being built")
	}
	return m, res, nil
}

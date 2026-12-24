package importer

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/parse"
	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// FirstRevision is what this panel would decide about the first revision of a list source, from its files and licence text alone: the
// scan of 6.2, the rules that need no history and the holds of 6.3, with no database and no disk. The real data run (17.7) is its
// caller. It calls the importer's own functions on purpose: a run that measured with rules of its own would accept what the panel
// refuses.
type FirstRevision struct {
	// Entries are the distinct entries; Lines, Bad and Bytes are what the parse counted; Lists is the number of lists of an export.
	Entries, Lines, Bad, Bytes, Lists int64
	// Addresses are the bare address lines a domain list had, which are dropped; Exceptions the allow rules of an adblock-dns list and
	// UnreadExceptions those of them left out because they cannot be read.
	Addresses, Exceptions, UnreadExceptions int64
	// PatternRemoved are the blocking rules of an adblock-dns list that its wildcard allow rules took out.
	PatternRemoved int64
	// Modes are the entries per mode of a source with `expect_modes`.
	Modes map[string]int64
	// Version and Modified are the dates of the header, zero when the source states none.
	Version, Modified time.Time
	// Digest names the content: the SHA-256 of the decompressed files and then the licence text.
	Digest []byte
	// Holds are the reasons a panel would hold the revision for a person (6.3); none means it is accepted.
	Holds []string
	// Refused is the closed word the source fails with (6.2); when it is set nothing else is.
	Refused string
}

// JudgeFirst judges files (the gzip files of the source in registry order; for a cut of the export, the export's one file) as the
// first revision at now. The error is for what says nothing about the source: a context that ended.
func JudgeFirst(ctx context.Context, reg *source.Registry, src source.Source, files []io.Reader, licence []byte, now time.Time) (FirstRevision, error) {
	// The compare key only tells entries apart inside this one call, so any 16 bytes serve.
	sc, err := scan(ctx, reg, src, files, licence, make([]byte, 16))
	// The three methods below read nothing of the Catalog for a first revision; an empty one keeps them the product's own code.
	c := new(Catalog)
	if err == nil {
		err = c.checkScan(src, sc)
	}
	if err != nil {
		var f *failure
		if errors.As(err, &f) {
			return FirstRevision{Refused: f.reason}, nil
		}
		return FirstRevision{}, err
	}
	holds, err := c.judge(decideIn{src: src, sc: sc, licence: licence}, sc, loaded{}, nil, now)
	if err != nil {
		var pe *parse.Error
		if errors.As(err, &pe) {
			return FirstRevision{Refused: string(pe.Code)}, nil
		}
		return FirstRevision{}, err
	}
	return FirstRevision{
		Entries: int64(len(sc.keys)), Lines: sc.stats.Lines, Bad: sc.stats.Bad, Bytes: sc.bytes, Lists: sc.lists, Modes: sc.modes,
		Version: sc.stamps.Version, Modified: sc.stamps.Modified, Digest: sc.sha, Holds: holds,
		Addresses: sc.stats.Drops[parse.DropAddress], Exceptions: sc.stats.Exceptions, UnreadExceptions: sc.stats.UnreadExceptions,
		PatternRemoved: sc.stats.PatternRemoved,
	}, nil
}

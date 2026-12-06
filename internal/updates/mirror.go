package updates

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/fetch"
)

// The binary classes' online source (p6-ops 6.1, 6.5): the release mirror, an https base with index.json and the .ctrlz files, and for Xray
// the version of the latest release from GitHub. Both are hints: the mirror can withhold a release and cannot forge one, because every
// file it serves is verified against the root like any other, and the GitHub answer only sets the "a newer release exists" note. Nothing
// here installs: a fetched file is staged and offered to the nodes, and a person runs the upgrade (6.1 "never without a person's command").

const (
	xrayLatestURL = "https://api.github.com/repos/XTLS/Xray-core/releases/latest"
	// maxHintBytes bounds index.json and the GitHub answer: both are a few hundred bytes.
	maxHintBytes = 1 << 20
)

var (
	hintFileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.ctrlz$`)
	xrayTagRE  = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+){1,3}$`)
)

// hint is one row of index.json: the version the mirror holds of a kind, the file and its size. Unsigned (6.1).
type hint struct {
	Version json.Number `json:"version"`
	File    string      `json:"file"`
	Size    int64       `json:"size"`
}

// readIndex fetches and parses index.json: {kind: {version, file, size}}.
func (e *Engine) readIndex(ctx context.Context) (map[string]hint, Code) {
	var buf bytes.Buffer
	_, err := e.cfg.Release.Get(ctx, fetch.Request{URL: strings.TrimRight(e.cfg.MirrorBase, "/") + "/index.json", MaxBytes: maxHintBytes}, &buf)
	if err != nil {
		return nil, fetchCode(err)
	}
	var idx map[string]hint
	dec := json.NewDecoder(&buf)
	dec.UseNumber()
	if err := dec.Decode(&idx); err != nil {
		return nil, CodeBadFile
	}
	return idx, ""
}

// xrayLatest asks GitHub for the tag of the latest Xray release, and only the tag.
func (e *Engine) xrayLatest(ctx context.Context) (string, Code) {
	var buf bytes.Buffer
	if _, err := e.cfg.Release.Get(ctx, fetch.Request{URL: xrayLatestURL, MaxBytes: maxHintBytes}, &buf); err != nil {
		return "", fetchCode(err)
	}
	var v struct {
		Tag string `json:"tag_name"`
	}
	if err := json.Unmarshal(buf.Bytes(), &v); err != nil || !xrayTagRE.MatchString(v.Tag) {
		return "", CodeBadFile
	}
	return v.Tag, ""
}

// runRelease is one try of a binary class. It learns what is available, fetches a newer file when the mirror holds one (never for the
// panel, whose bundle only the host tool takes), imports it through the inbox so every check of 6.2 applies, and says what is newer than
// the panel's own newest.
func (e *Engine) runRelease(ctx context.Context, spec Spec) (outcome, error) {
	kn := KindName(spec.Kind)
	have, err := e.highestOf(ctx, spec.Kind)
	if err != nil {
		return outcome{}, err
	}
	o := outcome{setAvailable: true}
	var h hint
	var mirrorHas bool
	if e.cfg.MirrorBase != "" {
		idx, code := e.readIndex(ctx)
		if code != "" {
			if ctx.Err() != nil {
				return outcome{}, ctx.Err()
			}
			return outcome{code: code}, nil
		}
		h, mirrorHas = idx[kn]
	}
	newer := false
	if mirrorHas {
		n, perr := h.Version.Int64()
		if perr != nil || n <= 0 {
			return outcome{code: CodeBadFile}, nil
		}
		if uint64(n) > have {
			newer = true
			o.available = strconv.FormatInt(n, 10)
		}
	}
	if spec.Class == ClassXray && !newer {
		tag, code := e.xrayLatest(ctx)
		if code != "" {
			if ctx.Err() != nil {
				return outcome{}, ctx.Err()
			}
			return outcome{code: code}, nil
		}
		known, err := e.hasTag(ctx, kn, tag)
		if err != nil {
			return outcome{}, err
		}
		if !known {
			o.available = tag
		}
	}
	if newer && spec.Class != ClassPanel {
		code, err := e.fetchFromMirror(ctx, h)
		if err != nil {
			return outcome{}, err
		}
		if code != "" {
			o.code = code
			return o, nil
		}
		// The import ran. What is still newer than the newest version is what the row keeps as available.
		now, err := e.highestOf(ctx, spec.Kind)
		if err != nil {
			return outcome{}, err
		}
		if n, _ := h.Version.Int64(); uint64(n) <= now {
			o.available = ""
		}
	}
	return o, nil
}

// hasTag says a bundle of the kind with this tag is in the tree, whatever its state.
func (e *Engine) hasTag(ctx context.Context, kn, tag string) (bool, error) {
	var found bool
	err := e.db.Do(ctx, func(tx Tx) error {
		rows, err := tx.BundlesOfKind(kn, 64)
		for _, b := range rows {
			if b.Tag == tag {
				found = true
			}
		}
		return err
	})
	return found, err
}

// fetchFromMirror downloads a hint's file into the inbox and imports it at once as origin mirror. The return is the code the file came to:
// "" when it was read (staged, unchanged or held), a fetch code when the download failed, the file's refusal code when the archive reader
// or the importer refused it.
func (e *Engine) fetchFromMirror(ctx context.Context, h hint) (Code, error) {
	if !hintFileRE.MatchString(h.File) || h.Size <= 0 || h.Size > fetch.MaxBytesCeiling {
		return CodeBadFile, nil
	}
	if !e.checkSpace(h.Size) {
		return CodeNoSpace, nil
	}
	if err := e.renew(ctx); err != nil {
		return "", err
	}
	in, err := openRoot(e.cfg.InboxDir)
	if err != nil {
		return "", err
	}
	defer in.Close()
	id, err := randomName()
	if err != nil {
		return "", err
	}
	part := id + ".part"
	f, err := in.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		return "", err
	}
	sum := sha256.New()
	_, gerr := e.cfg.Release.Get(ctx, fetch.Request{URL: strings.TrimRight(e.cfg.MirrorBase, "/") + "/" + h.File, MaxBytes: h.Size}, io.MultiWriter(f, sum))
	if cerr := f.Close(); gerr == nil {
		gerr = cerr
	}
	if gerr != nil {
		_ = in.Remove(part)
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return fetchCode(gerr), nil
	}
	name := hex.EncodeToString(sum.Sum(nil)) + ctrlzExt
	if err := in.Rename(part, name); err != nil {
		_ = in.Remove(part)
		return "", err
	}
	e.mirrorFiles[name] = true
	code, err := e.importInboxFile(ctx, in, name)
	if err != nil {
		return "", err
	}
	if errors.Is(ctx.Err(), context.Canceled) {
		return "", ctx.Err()
	}
	return code, nil
}

// Command mkpanelfile makes a validly signed panel release file that holds one small text file, for the end-to-end restore of
// scripts/compose-restore-e2e.sh (T-353). `restore rehearse --release` judges the signature and the tag of the file's manifest, and
// for a rehearsal of the installed release it reads nothing else, so the CI run needs no full release build (images, packages).
//
//	mkpanelfile --tag N --root root.json --key FILE --key FILE --out FILE
//
// It is a harness and never part of a release: the file it makes installs nothing, and `ctrlz-release` stays the one builder of
// real release files.
package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"google.golang.org/protobuf/proto"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/release"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr, appclock.Now())) }

const (
	payloadName = "e2e.txt"
	payload     = "ctrlz CI: a panel file that only a restore rehearsal reads (T-353).\n"
	// lifetime keeps a slow or re-run CI job from failing on the file's expiry.
	lifetime = 7 * 24 * time.Hour
)

type keyList []string

func (k *keyList) String() string     { return "" }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

func run(args []string, errw io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("mkpanelfile", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var tag, rootPath, out string
	var keys keyList
	fs.StringVar(&tag, "tag", "", "")
	fs.StringVar(&rootPath, "root", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.Var(&keys, "key", "")
	if err := fs.Parse(args); err != nil || tag == "" || rootPath == "" || out == "" || len(keys) == 0 || fs.NArg() != 0 {
		fmt.Fprintln(errw, "usage: mkpanelfile --tag N --root root.json --key FILE [--key FILE]... --out FILE")
		return 2
	}
	if err := Make(tag, rootPath, keys, out, now); err != nil {
		fmt.Fprintf(errw, "mkpanelfile: %v\n", err)
		return 1
	}
	return 0
}

// Make writes the file: it signs with the given keys, reads the result back with the archive reader a server uses, and writes
// only what that reader accepted.
func Make(tag, rootPath string, keyPaths []string, out string, now time.Time) error {
	if !release.ValidName(tag) {
		return errors.New("the tag is a release name such as 1.0.0")
	}
	root, err := trust.ReadRootFile(rootPath)
	if err != nil {
		return fmt.Errorf("root file: %w", err)
	}
	var signers []ed25519.PrivateKey
	for _, p := range keyPaths {
		b, err := trust.ReadKeyFile(p)
		if err != nil {
			return fmt.Errorf("key file %s: %w", filepath.Base(p), err)
		}
		priv, err := trust.ParsePrivate(b)
		if err != nil {
			return fmt.Errorf("key file %s: %w", filepath.Base(p), err)
		}
		signers = append(signers, priv)
	}
	sum := sha256.Sum256([]byte(payload))
	v := manifest.VersionNumber(now.Unix())
	k := signv1.Kind_KIND_PANEL
	m := &signv1.Manifest{
		Kind: k, Version: v, MinVersion: v, Tag: tag, CreatedAt: now.Unix(), ExpiresAt: now.Add(lifetime).Unix(),
		Files: []*signv1.FileEntry{{Path: payloadName, Sha256: sum[:], Size: uint64(len(payload))}},
	}
	if err := manifest.CheckManifest(m); err != nil {
		return err
	}
	raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
	if err != nil {
		return err
	}
	env := &signv1.Envelope{PayloadType: manifest.ManifestPayloadType(k), Payload: raw}
	if err := trust.SignManifest(env, signers, root, now); err != nil {
		return err
	}
	var buf bytes.Buffer
	open := func(string) (io.ReadCloser, error) { return io.NopCloser(bytes.NewReader([]byte(payload))), nil }
	if err := manifest.WriteArchive(&buf, env, m, open); err != nil {
		return err
	}
	if _, err := manifest.ReadArchive(bytes.NewReader(buf.Bytes()), root, k, now.Unix(),
		func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return discard{}, nil }); err != nil {
		return fmt.Errorf("the file is refused by the archive reader: %w", err)
	}
	return trust.WriteNew(out, buf.Bytes(), 0o644)
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) Close() error                { return nil }

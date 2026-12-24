// Command mkreserved makes the one file of a reserved kind that the lab's import step needs (p6-ops 11.6): a validly
// signed `certs` or `images` bundle, so that the panel's own refusal (code kind_refused, p6-ops 1.2) is what the lab sees
// and not a refusal of a bad signature.
//
//	mkreserved --kind certs|images --root root.json --key FILE [--key FILE]... --out FILE
//
// It lives in the lab harness and never in `ctrlz-release`: the product builder refuses both kinds on purpose
// (internal/release Params.check: "a file nobody can import is no build"), so a product tool that could make them would
// contradict that rule. Nothing here is built into a release image; scripts/vmlab/lab-release.sh builds it with the other
// lab tools and runs it once the lab root exists.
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
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

func main() { os.Exit(run(os.Args[1:], os.Stderr, appclock.Now())) }

// payloadName is the one file the bundle carries. The importer refuses the kind before it reads a file, so the content only
// has to make a manifest that passes manifest.CheckManifest.
const payloadName = "reserved.txt"

// payload says in words what the file is, in case someone opens it.
const payload = "ctrlz lab: a bundle of a reserved kind, made to be refused on import (p6-ops 1.2).\n"

// lifetime is the validity of the lab's file. The lab runs for hours, so a day would do; a week keeps a rerun of the same
// release from failing on a clock.
const lifetime = 7 * 24 * time.Hour

type keyList []string

func (k *keyList) String() string     { return "" }
func (k *keyList) Set(v string) error { *k = append(*k, v); return nil }

func run(args []string, errw io.Writer, now time.Time) int {
	fs := flag.NewFlagSet("mkreserved", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var kind, rootPath, out string
	var keys keyList
	fs.StringVar(&kind, "kind", "", "")
	fs.StringVar(&rootPath, "root", "", "")
	fs.StringVar(&out, "out", "", "")
	fs.Var(&keys, "key", "")
	if err := fs.Parse(args); err != nil || kind == "" || rootPath == "" || out == "" || len(keys) == 0 || fs.NArg() != 0 {
		fmt.Fprintln(errw, "usage: mkreserved --kind certs|images --root root.json --key FILE [--key FILE]... --out FILE")
		return 2
	}
	if err := Make(kind, rootPath, keys, out, now); err != nil {
		fmt.Fprintf(errw, "mkreserved: %v\n", err)
		return 1
	}
	return 0
}

// reservedKinds are the kinds this tool makes, and only these: making any other kind is the product builder's job.
func reservedKinds() map[string]signv1.Kind {
	return map[string]signv1.Kind{"certs": signv1.Kind_KIND_CERTS, "images": signv1.Kind_KIND_IMAGES}
}

// Make writes the file. It signs with the given keys, checks the signature against the root with the reader a server uses,
// and writes the file only after that read-back passed, by a rename, so a file that exists is a file the reader accepted.
func Make(kind, rootPath string, keyPaths []string, out string, now time.Time) error {
	k, ok := reservedKinds()[kind]
	if !ok {
		return errors.New("the kind is certs or images: any other kind is built by ctrlz-release")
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
	m := &signv1.Manifest{
		Kind: k, Version: v, MinVersion: v, CreatedAt: now.Unix(), ExpiresAt: now.Add(lifetime).Unix(),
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
	// The reader a panel runs, with nothing held: what it accepts here it accepts in the lab.
	got, err := manifest.ReadArchive(bytes.NewReader(buf.Bytes()), root, k, now.Unix(),
		func(signv1.Kind) uint64 { return 0 },
		func(string, uint64) (io.WriteCloser, error) { return discard{}, nil })
	if err != nil {
		return fmt.Errorf("the file is refused by the archive reader: %w", err)
	}
	if got.Kind != k {
		return errors.New("the archive reader returned another kind")
	}
	return trust.WriteNew(out, buf.Bytes(), 0o644)
}

type discard struct{}

func (discard) Write(p []byte) (int, error) { return len(p), nil }
func (discard) Close() error                { return nil }

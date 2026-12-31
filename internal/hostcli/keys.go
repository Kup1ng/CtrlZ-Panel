package hostcli

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The online keys of the panel host (p6-ops 3.3, 4.1), by their file names in the secrets directory. scripts/gen-secrets.sh
// uses the same names and the same form, and keeps a file that is there.
const (
	policyKey  = "policy_key"
	catalogKey = "catalog_key"
)

// runKeys is `ctrlz-host keys --out DIR` (p6-ops 9.3): it makes policy_key and catalog_key in the secrets directory when
// they are missing, and writes their public halves to DIR for the owner to carry to the offline machine, where the root is
// made. An existing key stays. `keys --new catalog` replaces the catalog key (4.2 step 2). `keys --new acme` is O6's (5.2).
func runKeys(ctx context.Context, env Env, args []string) int {
	// The commands on the key encryption keys (p7-admin-ops 10.10.9; keyops.go). The rest of this command is about the two signing keys.
	if len(args) > 0 {
		switch args[0] {
		case "status":
			return runKeysStatus(ctx, env, args[1:])
		case "declare-lost":
			return runKeysLost(ctx, env, args[1:])
		}
	}
	fs := flag.NewFlagSet("keys", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var out, fresh string
	fs.StringVar(&out, "out", "", "")
	fs.StringVar(&fresh, "new", "", "")
	if err := fs.Parse(args); err != nil || fs.NArg() != 0 {
		return usage(env)
	}
	switch fresh {
	case "":
		if out == "" {
			fmt.Fprintln(env.Stderr, "ctrlz-host keys: --out DIR is required: the public halves go there")
			return ExitUsage
		}
	case "catalog":
	case "acme":
		fmt.Fprintf(env.Stderr, "ctrlz-host keys --new acme: %v (package O6 of P6)\n", ErrNotBuilt)
		return ExitNotBuilt
	default:
		return usage(env)
	}
	// A restore in progress brings the old keys (P7 9.6); a fresh policy_key or catalog_key made now would be one no root names.
	return guarded(ctx, env, "keys", true, func() int {
		var err error
		if fresh == "" {
			err = makeKeys(env, out)
		} else {
			err = newCatalogKey(env, out)
		}
		if err != nil {
			fmt.Fprintf(env.Stderr, "ctrlz-host keys: %v\n", err)
			return ExitFailed
		}
		return ExitOK
	})
}

// secureSecretsDir makes sure the secrets directory is a real directory of mode 0700. The keys in it are 0444 so the
// containers can read them, which makes the directory's mode the only thing keeping them private: MkdirAll sets a mode only on
// a directory it creates, so one made earlier by hand (umask 022) or by a restore is tightened here, before any key is written.
func secureSecretsDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	st, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() {
		return fmt.Errorf("%s is not a directory (a link is not followed)", dir)
	}
	if st.Mode().Perm() != 0o700 {
		if err := os.Chmod(dir, 0o700); err != nil {
			return fmt.Errorf("making %s private: %w", dir, err)
		}
	}
	return nil
}

func makeKeys(env Env, outDir string) error {
	if err := secureSecretsDir(env.SecretsDir); err != nil {
		return err
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	for _, name := range []string{policyKey, catalogKey} {
		pub, made, err := ensureKey(env, name)
		if err != nil {
			return err
		}
		pem, err := trust.MarshalPublic(pub)
		if err != nil {
			return err
		}
		// The public half the owner carries is a file of its own, and a second run writes the same bytes again.
		if err := trust.Replace(filepath.Join(outDir, name+"_pub"), pem, 0o644); err != nil {
			return err
		}
		verb := "kept"
		if made {
			verb = "made"
		}
		fmt.Fprintf(env.Stdout, "%s %s: key id %s, public half in %s\n", verb, name, trust.KeyIDHex(pub), filepath.Join(outDir, name+"_pub"))
	}
	return nil
}

// ensureKey returns the public half of the key `name` in the secrets directory, making the key when it is not there. A key that is
// there is read, never changed: a key replaced is a new identity (the nodes pin the policy key's public half in root.json), and
// a public file that does not belong to its private file is an error and not a thing to fix quietly, as gen-secrets.sh's gen_pub.
func ensureKey(env Env, name string) (pub ed25519.PublicKey, made bool, err error) {
	keyPath := filepath.Join(env.SecretsDir, name)
	pubPath := keyPath + "_pub"
	raw, err := trust.ReadKeyFile(keyPath)
	switch {
	case err == nil:
		priv, perr := trust.ParsePrivate(raw)
		if perr != nil {
			return nil, false, fmt.Errorf("%s exists and is not an Ed25519 key in PEM form; move it away and run this again", keyPath)
		}
		pub = trust.PublicOf(priv)
	case errors.Is(err, os.ErrNotExist):
		var priv ed25519.PrivateKey
		if _, priv, err = ed25519.GenerateKey(env.Rand); err != nil {
			return nil, false, err
		}
		pem, err := trust.MarshalPrivate(priv)
		if err != nil {
			return nil, false, err
		}
		// 0444 like every secret of the directory: the containers read it as whatever user their image runs as, and the
		// directory itself (0700) is what keeps it private to the host's administrator.
		if err := trust.WriteNew(keyPath, pem, 0o444); err != nil {
			return nil, false, fmt.Errorf("writing %s: %w", name, err)
		}
		pub, made = trust.PublicOf(priv), true
	default:
		return nil, false, fmt.Errorf("reading %s: %w", name, err)
	}
	want, err := trust.MarshalPublic(pub)
	if err != nil {
		return nil, false, err
	}
	have, err := trust.ReadKeyFile(pubPath)
	switch {
	case err == nil:
		if !bytes.Equal(have, want) {
			return nil, false, fmt.Errorf("%s does not belong to %s; delete it (and whatever was made from it) and run this again", filepath.Base(pubPath), name)
		}
	case errors.Is(err, os.ErrNotExist):
		if err := trust.WriteNew(pubPath, want, 0o444); err != nil {
			return nil, false, fmt.Errorf("writing %s: %w", filepath.Base(pubPath), err)
		}
	default:
		return nil, false, fmt.Errorf("reading %s: %w", filepath.Base(pubPath), err)
	}
	return pub, made, nil
}

// newCatalogKey is `keys --new catalog` (p6-ops 4.2 step 2): a new catalog_key, with the old one's id kept as the panel's in
// catalog-keys.json so the data bundles it signed stay the panel's until the root that names the new key is installed. The old
// private key is kept beside the new one, named by its id, so a run that is abandoned can put it back; the operator deletes it
// once the new root is installed. Until that root is installed, publishing of data kinds fails.
func newCatalogKey(env Env, outDir string) error {
	keyPath := filepath.Join(env.SecretsDir, catalogKey)
	raw, err := trust.ReadKeyFile(keyPath)
	if err != nil {
		return fmt.Errorf("there is no catalog_key to replace (%w): run `ctrlz-host keys --out DIR` first", err)
	}
	// The directory exists now; its mode is what keeps the new 0444 key private.
	if err := secureSecretsDir(env.SecretsDir); err != nil {
		return err
	}
	oldPriv, err := trust.ParsePrivate(raw)
	if err != nil {
		return fmt.Errorf("catalog_key is not an Ed25519 key in PEM form")
	}
	oldID := trust.KeyIDHex(trust.PublicOf(oldPriv))
	_, newPriv, err := ed25519.GenerateKey(env.Rand)
	if err != nil {
		return err
	}
	newPEM, err := trust.MarshalPrivate(newPriv)
	if err != nil {
		return err
	}
	newPub, err := trust.MarshalPublic(trust.PublicOf(newPriv))
	if err != nil {
		return err
	}
	newID := trust.KeyIDHex(trust.PublicOf(newPriv))

	// 1. The old key's copy, so nothing is lost. The same name with the same bytes is what an earlier run left.
	oldCopy := filepath.Join(env.SecretsDir, catalogKey+"."+oldID+".old")
	if err := trust.WriteNew(oldCopy, raw, 0o400); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("keeping the old key: %w", err)
	}
	// 2. The list first, the key file after: an id in the list that never signs anything is harmless, a key that signs with an
	// id the list does not hold is a refused bundle.
	if st, err := os.Stat(env.TrustDir); err == nil && st.IsDir() {
		ck, err := trust.ReadCatalogKeys(env.TrustDir)
		if err != nil {
			return err
		}
		if err := trust.WriteCatalogKeys(env.TrustDir, ck.WithPanelKey(oldID).WithPanelKey(newID)); err != nil {
			return err
		}
	} else {
		fmt.Fprintf(env.Stdout, "note: %s does not exist yet, so catalog-keys.json is not written; `install` writes it\n", env.TrustDir)
	}
	// 3. The new key.
	if err := trust.Replace(keyPath, newPEM, 0o444); err != nil {
		return err
	}
	if err := trust.Replace(keyPath+"_pub", newPub, 0o444); err != nil {
		return err
	}
	if outDir != "" {
		if err := os.MkdirAll(outDir, 0o755); err != nil {
			return err
		}
		if err := trust.Replace(filepath.Join(outDir, catalogKey+"_pub"), newPub, 0o644); err != nil {
			return err
		}
		fmt.Fprintf(env.Stdout, "public half written to %s\n", filepath.Join(outDir, catalogKey+"_pub"))
	}
	fmt.Fprintf(env.Stdout, "new catalog_key: key id %s (the old one, %s, stays the panel's until the new root is installed)\n", newID, oldID)
	fmt.Fprintf(env.Stdout, "the old private key is kept as %s; delete it after the new root is installed\n", filepath.Base(oldCopy))
	// --catalog-pub is the whole list: one key alone would drop the old key and the offline catalog key at once.
	fmt.Fprintln(env.Stdout, "next: on the offline machine make a root whose catalog list names the old public half, this new one and catalog_offline.key.pub")
	fmt.Fprintln(env.Stdout, "      (ctrlz-root rotate --catalog-pub OLD --catalog-pub NEW --catalog-pub catalog_offline.key.pub ...), install it with `ctrlz-host root install`, which restarts the services")
	return nil
}

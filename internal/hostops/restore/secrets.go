package restore

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
	"google.golang.org/protobuf/proto"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
	"github.com/Kup1ng/CtrlZ-Panel/internal/keyring"
	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The placing of a `secrets` object (p7-admin-ops 9.6 steps 1 and 4, 9.13 item 17). The object is opened in memory by the caller; this file
// decides which of its files reach the disk, where, and with which mode. Plain bytes reach the disk only at their destination, by a temporary
// name and a rename, and no byte of a file is printed, returned in an error or written to restore.json.

// SecretsMode says what a restore does with the secrets set.
type SecretsMode string

const (
	// SecretsLive is a live server without --secrets: nothing is placed, and step 1 refuses when a file the Compose file names is missing.
	SecretsLive SecretsMode = "live"
	// SecretsReplace is --secrets: every listed file that the object holds replaces the live one, and a live file the object lacks stays.
	SecretsReplace SecretsMode = "replace"
	// SecretsNew is a new server, where no file the Compose file names exists: everything listed is placed without a flag.
	SecretsNew SecretsMode = "new"
)

// The places of the real host (p6-ops 3.3).
const (
	DefaultSecretsDir = "/srv/ctrlz/secrets"
	DefaultComposeEnv = "/etc/ctrlz/compose.env"
	DefaultTrustDir   = "/etc/ctrlz/trust"
	DefaultConfDir2   = "/etc/ctrlz/backup"
	DefaultReleaseDir = "/opt/ctrlz/current"
)

// SecretsConfig is where the files go and where the objects come from. A zero field is the real place.
type SecretsConfig struct {
	Dir, ComposeEnv, Trust, Conf string
	// ReleaseDir is the tree of the release in use (the link /opt/ctrlz/current), read at each call so a version switch is followed.
	ReleaseDir func() string
	// Release is the name of the release in use, for the line that says the object names another.
	Release func() string
	// Open gives the newest verified `secrets` object, in memory; OpenLine gives the one of a given line (the key lines of step 8 look in older ones).
	Open     func(ctx context.Context) (*SecretsSet, catalog.Line, error)
	OpenLine func(ctx context.Context, l catalog.Line) (*SecretsSet, error)
}

func (c SecretsConfig) withDefaults() SecretsConfig {
	d := func(p *string, v string) {
		if *p == "" {
			*p = v
		}
	}
	d(&c.Dir, DefaultSecretsDir)
	d(&c.ComposeEnv, DefaultComposeEnv)
	d(&c.Trust, DefaultTrustDir)
	d(&c.Conf, DefaultConfDir2)
	if c.ReleaseDir == nil {
		c.ReleaseDir = func() string { return DefaultReleaseDir }
	}
	return c
}

// SecretsPlacer is implemented by a Host that places the secrets set. Step 4 asks the mode, saves the flag word `secrets` when the mode is new
// (so a killed run goes on in the same mode), and then places.
type SecretsPlacer interface {
	// SecretsMode says the mode and, for a live server, the Compose secret files that are missing or empty.
	SecretsMode(ctx context.Context, st State) (SecretsMode, []string, error)
	// PlaceSecrets places the set in that mode. It prints names and counts only.
	PlaceSecrets(ctx context.Context, st State, mode SecretsMode) (Placed, error)
}

// Placed is what a placing did.
type Placed struct {
	Mode  SecretsMode
	Line  int64 // the catalog line of the object
	Files int
	// KeptKekLines is the number of key lines the server had and the object lacked, which the merge of a kek file kept.
	KeptKekLines int
}

var (
	_            SecretsPlacer = (*RealHost)(nil)
	envKeyRe                   = regexp.MustCompile(`^[A-Z][A-Z0-9_]{0,63}$`)
	envLineKeyRe               = regexp.MustCompile(`^\s*#?\s*([A-Z][A-Z0-9_]{0,63})=`)
)

// installOwned are the lines of compose.env that the install writes for this host, never the object's.
func installOwned() map[string]bool {
	return map[string]bool{"CTRLZ_ENV_FILE": true, "CTRLZ_SECRETS_DIR": true, "CTRLZ_HUB_HOST": true, "CTRLZ_PANEL_HOST": true, "CTRLZ_ADMIN_HOST": true,
		"CTRLZ_WORKER_DNS1": true, "CTRLZ_WORKER_DNS2": true, "CTRLZ_WORKER_DNS3": true}
}

func (h *RealHost) secretsCfg() SecretsConfig { return h.Secrets.withDefaults() }

func kekOK(base string) bool {
	d, ok := strings.CutPrefix(base, "kek_")
	return ok && d != "root" && keyring.ValidDomain(d)
}

// SecretsMode implements SecretsPlacer: it reads the Compose file of the release in use and looks at the files it names.
func (h *RealHost) SecretsMode(_ context.Context, st State) (SecretsMode, []string, error) {
	c := h.secretsCfg()
	names, err := composeSecretNames(filepath.Join(c.ReleaseDir(), "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		return "", nil, err
	}
	var missing []string
	for _, n := range names {
		fi, err := os.Lstat(filepath.Join(c.Dir, n))
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return "", nil, err
		}
		// A file that is empty by design is present; any other empty file is a fault, like a missing one (C1R-2).
		if err != nil || !fi.Mode().IsRegular() || (fi.Size() == 0 && !emptyByDesign[n]) {
			missing = append(missing, n)
		}
	}
	switch {
	case len(missing) == len(names):
		return SecretsNew, nil, nil
	case hasFlag(st.Flags, "secrets"):
		return SecretsReplace, missing, nil
	}
	return SecretsLive, missing, nil
}

// writeRooted writes b to name below root by a temporary name and a rename, with mode, so a reader sees the old file or the whole new one.
func writeRooted(root *os.Root, name string, b []byte, mode os.FileMode) (err error) {
	var r [6]byte
	if _, err := rand.Read(r[:]); err != nil {
		return err
	}
	tmp := ".tmp-" + hex.EncodeToString(r[:])
	f, err := root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = root.Remove(tmp)
		}
	}()
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if err = root.Chmod(tmp, mode); err != nil {
		return err
	}
	return root.Rename(tmp, name)
}

// PlaceSecrets implements SecretsPlacer.
func (h *RealHost) PlaceSecrets(ctx context.Context, st State, mode SecretsMode) (Placed, error) {
	pl := Placed{Mode: mode}
	if mode == SecretsLive {
		return pl, nil
	}
	c := h.secretsCfg()
	if c.Open == nil {
		return pl, errors.New("no secrets object is wired")
	}
	set, line, err := c.Open(ctx)
	if err != nil {
		return pl, err
	}
	defer set.Wipe()
	pl.Line = line.N
	rel := c.ReleaseDir()
	names, err := composeSecretNames(filepath.Join(rel, "deploy", "compose", "docker-compose.yml"))
	if err != nil {
		return pl, err
	}
	known := map[string]bool{}
	for _, n := range names {
		known[n] = true
	}
	left := append([]string(nil), set.Left...)
	keys := make([]string, 0, len(set.Entries))
	for k := range set.Entries {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	// secrets/: 0444 files in a 0700 directory, as gen-secrets.sh writes them.
	if err := os.MkdirAll(c.Dir, 0o700); err != nil {
		return pl, err
	}
	if err := os.Chmod(c.Dir, 0o700); err != nil {
		return pl, err
	}
	sroot, err := os.OpenRoot(c.Dir)
	if err != nil {
		return pl, err
	}
	defer sroot.Close()
	for _, k := range keys {
		base, ok := strings.CutPrefix(k, "secrets/")
		if !ok {
			continue
		}
		if !secretNameRe.MatchString(base) || !(known[base] || kekOK(base)) || (len(set.Entries[k]) == 0 && !emptyByDesign[base]) {
			left = append(left, k)
			continue
		}
		if kekOK(base) {
			// A key file is merged with the one on this server, never replaced: a line above the object's newest is a line that sealed rows here (C1R-SEC-r2-2).
			kept, err := placeKek(sroot, base, set.Entries[k])
			if err != nil {
				return pl, fmt.Errorf("secret file %s could not be placed: %w", base, err)
			}
			if len(kept) > 0 {
				h.say("secrets: %s: %d key lines of this server that the object lacks were kept, the numbers %v", base, len(kept), kept)
				pl.KeptKekLines += len(kept)
			}
			pl.Files++
			continue
		}
		if keepLiveSigningKey(c, base, set.Entries[k]) {
			h.say("secrets: %s: kept as this server has it, because the installed root grants its key and does not grant the object's (a rotation of p7-admin-ops 10.6 came after that object)", base)
			continue
		}
		if err := writeRooted(sroot, base, set.Entries[k], 0o444); err != nil {
			return pl, fmt.Errorf("secret file %s could not be placed: %w", base, err)
		}
		pl.Files++
	}
	// Docker Compose bind-mounts each secret file, and a source that does not exist stops hub and worker (step 10). A file that is empty by
	// design and that the object lacks (a set from before it existed) is made empty on a new server, as gen-secrets.sh makes it (C1R-2).
	if mode == SecretsNew {
		for _, n := range names {
			if !emptyByDesign[n] {
				continue
			}
			if _, err := sroot.Lstat(n); errors.Is(err, os.ErrNotExist) {
				if err := writeRooted(sroot, n, nil, 0o444); err != nil {
					return pl, fmt.Errorf("secret file %s could not be placed: %w", n, err)
				}
				pl.Files++
			}
		}
	}

	n, l, err := h.placeComposeEnv(c, set, rel)
	if err != nil {
		return pl, err
	}
	pl.Files += n
	left = append(left, l...)

	n, l, err = h.placeTrust(c, set)
	if err != nil {
		return pl, err
	}
	pl.Files += n
	left = append(left, l...)

	n, l, err = h.placeBackupFiles(c, set)
	if err != nil {
		return pl, err
	}
	pl.Files += n
	left = append(left, l...)

	h.say("secrets: mode %s, object of catalog line %d, %d files placed", mode, line.N, pl.Files)
	for _, l := range left {
		h.say("secrets: left out, not on the list: %q", l)
	}
	if set.Release != "" && c.Release != nil && c.Release() != "" && set.Release != c.Release() {
		h.say("secrets: the object was written under release %q and this host runs %q", set.Release, c.Release())
	}
	h.checkGrants(c)
	return pl, nil
}

// placeComposeEnv applies the object's compose.env key by key (hostops.ReplaceEnvLines), limited to the keys that the release's .env.example and
// profile files name, and never to the lines the install owns.
func (h *RealHost) placeComposeEnv(c SecretsConfig, set *SecretsSet, rel string) (int, []string, error) {
	raw, ok := set.Entries["compose.env"]
	if !ok {
		return 0, nil, nil
	}
	allowed, profileKeys, err := composeEnvKeys(rel)
	if err != nil {
		return 0, nil, err
	}
	cur, err := os.ReadFile(c.ComposeEnv)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return 0, nil, err
	}
	// The sizes of a profile fit the machine the object came from. When this host runs another profile (the object's `standard` on a `small`
	// machine), they would over-commit its memory, so the host keeps its own and the run prints how many it kept (C1R-10).
	hostProfile, objProfile := envValue(string(cur), "CTRLZ_PROFILE"), envValue(string(raw), "CTRLZ_PROFILE")
	keepProfile := hostProfile != "" && hostProfile != objProfile
	owned := installOwned()
	var want, left []string
	kept := 0
	for _, ln := range strings.Split(string(raw), "\n") {
		ln = strings.TrimRight(ln, "\r")
		if strings.TrimSpace(ln) == "" || strings.HasPrefix(strings.TrimSpace(ln), "#") {
			continue
		}
		k, v, ok := strings.Cut(ln, "=")
		k = strings.TrimSpace(k)
		switch {
		case !ok || !envKeyRe.MatchString(k) || strings.ContainsAny(v, "\x00"):
			left = append(left, "compose.env: a line that is no KEY=value")
		case owned[k]:
			// the host's own line stays the host's; not even a name is worth a line of output
		case !allowed[k]:
			left = append(left, "compose.env: "+k)
		case keepProfile && profileKeys[k]:
			kept++
		default:
			want = append(want, k+"="+v)
		}
	}
	if kept > 0 {
		h.say("secrets: compose.env: %d profile-sized keys kept as this host has them (the object came from another profile)", kept)
	}
	text, _ := hostops.ReplaceEnvLines(string(cur), want)
	if err := os.MkdirAll(filepath.Dir(c.ComposeEnv), 0o755); err != nil {
		return 0, left, err
	}
	root, err := os.OpenRoot(filepath.Dir(c.ComposeEnv))
	if err != nil {
		return 0, left, err
	}
	defer root.Close()
	if err := writeRooted(root, filepath.Base(c.ComposeEnv), []byte(text), 0o644); err != nil {
		return 0, left, fmt.Errorf("compose.env could not be placed: %w", err)
	}
	return 1, left, nil
}

// placeTrust places what the trust zone of the object holds that the installed root accepts or that cannot hurt: catalog-keys.json (the union
// with the installed list), versions.json (the installed panel version and the higher node version) and root.json only when the installed root
// proves it.
func (h *RealHost) placeTrust(c SecretsConfig, set *SecretsSet) (int, []string, error) {
	var left []string
	n := 0
	for k := range set.Entries {
		if !strings.HasPrefix(k, "trust/") {
			continue
		}
		switch {
		case k == "trust/root.json", k == "trust/catalog-keys.json", k == "trust/versions.json":
		case strings.HasPrefix(k, "trust/roots/") && rootsName.MatchString(strings.TrimPrefix(k, "trust/roots/")):
		default:
			left = append(left, k)
		}
	}
	sort.Strings(left)
	if err := os.MkdirAll(filepath.Join(c.Trust, trust.RootsDir), 0o755); err != nil {
		return 0, left, err
	}
	// The root goes first: catalog-keys.json is recomputed against the root that is installed once this has run (C1R-SEC-5).
	placed, note, err := placeRoot(c.Trust, set)
	if err != nil {
		return n, left, err
	}
	if placed {
		n++
	}
	if note != "" {
		h.say("secrets: root.json: %s", note)
	}
	if b, ok := set.Entries["trust/catalog-keys.json"]; ok {
		var theirs trust.CatalogKeys
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&theirs); err != nil || !hexIDs(theirs.Panel) {
			left = append(left, "trust/catalog-keys.json")
		} else if cur, err := trust.ReadCatalogKeys(c.Trust); err != nil {
			return n, left, err
		} else {
			// Panel is every catalog key id this host ever had, so the object's ids are added. Offline is never taken from the object: it is
			// the installed root's catalog grant less Panel, and the install always recomputes it (trust/catalogkeys.go).
			merged := trust.CatalogKeys{Panel: append(append([]string(nil), cur.Panel...), theirs.Panel...), Offline: cur.Offline}
			if r, rerr := trust.ReadRootFile(filepath.Join(c.Trust, trust.RootFile)); rerr == nil {
				merged = merged.ForRoot(r)
			}
			if mb, err := merged.Marshal(); err != nil {
				return n, left, err
			} else if err := trust.Replace(filepath.Join(c.Trust, trust.CatalogKeysFile), mb, 0o644); err != nil {
				return n, left, err
			}
			n++
		}
	}
	if b, ok := set.Entries["trust/versions.json"]; ok {
		var theirs trust.Versions
		dec := json.NewDecoder(bytes.NewReader(b))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&theirs); err != nil {
			left = append(left, "trust/versions.json")
		} else {
			cur, err := trust.ReadVersions(c.Trust)
			if err != nil {
				return n, left, err
			}
			out := cur
			if out.Panel == "" {
				out.Panel = theirs.Panel
			}
			out.Node, out.OSDebs = max(cur.Node, theirs.Node), max(cur.OSDebs, theirs.OSDebs)
			vb, err := json.MarshalIndent(out, "", "  ")
			if err != nil {
				return n, left, err
			}
			if err := trust.Replace(filepath.Join(c.Trust, trust.VersionsFile), append(vb, '\n'), 0o644); err != nil {
				return n, left, err
			}
			n++
		}
	}
	return n, left, nil
}

// envValue is the value of KEY in the text of an env file, "" when it is not there.
func envValue(text, key string) string {
	for _, ln := range strings.Split(text, "\n") {
		if k, v, ok := strings.Cut(strings.TrimRight(ln, "\r"), "="); ok && strings.TrimSpace(k) == key {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

// hexIDs says whether every id is 32 lower-case hex characters, the form of a key id in catalog-keys.json.
func hexIDs(ids []string) bool {
	for _, id := range ids {
		if raw, err := hex.DecodeString(id); err != nil || len(raw) != 16 || hex.EncodeToString(raw) != id {
			return false
		}
	}
	return true
}

var rootsName = regexp.MustCompile(`^[1-9][0-9]{0,8}\.json$`)

// placeRoot puts the object's root.json in place only when the installed root proves it: the same root, or the next versions in turn, each as an
// envelope of roots/<n>.json that manifest.VerifyRoot accepts from the root before it. Anything else leaves the installed root as it is and says so.
func placeRoot(dir string, set *SecretsSet) (placed bool, note string, err error) {
	raw, ok := set.Entries["trust/root.json"]
	if !ok {
		return false, "", nil
	}
	want, derr := trust.DecodeRoot(raw)
	if derr != nil {
		return false, "the object's root.json is not a root; the installed one is kept", nil
	}
	cur, rerr := trust.ReadRootFile(filepath.Join(dir, trust.RootFile))
	if rerr != nil {
		return false, "no installed root to judge the object's by; none is placed", nil
	}
	if proto.Equal(cur, want) {
		return false, "", nil
	}
	if want.Version <= cur.Version {
		return false, "the installed root is not older than the object's and differs from it; the installed one is kept", nil
	}
	type step struct {
		n   uint64
		env []byte
	}
	var steps []step
	r := cur
	for r.Version < want.Version {
		v := r.Version + 1
		b, ok := set.Entries["trust/roots/"+strconv.FormatUint(v, 10)+".json"]
		if !ok {
			return false, fmt.Sprintf("the object lacks the envelope of root version %d; the installed root is kept", v), nil
		}
		env, derr := trust.DecodeEnvelope(b)
		if derr != nil {
			return false, fmt.Sprintf("the envelope of root version %d does not read; the installed root is kept", v), nil
		}
		next, verr := manifest.VerifyRoot(env, r)
		if verr != nil {
			return false, fmt.Sprintf("the envelope of root version %d is refused by the root before it; the installed root is kept", v), nil
		}
		steps = append(steps, step{v, b})
		r = next
	}
	if !proto.Equal(r, want) {
		return false, "the chain of envelopes does not end at the object's root.json; the installed root is kept", nil
	}
	for _, s := range steps {
		if err := trust.Replace(filepath.Join(dir, trust.RootsDir, strconv.FormatUint(s.n, 10)+".json"), s.env, 0o644); err != nil {
			return false, "", err
		}
	}
	enc, err := trust.EncodeRoot(r)
	if err != nil {
		return false, "", err
	}
	// root.json comes last, as the install writes it: a stop before it leaves the old root and a chain that the next run completes.
	if err := trust.Replace(filepath.Join(dir, trust.RootFile), enc, 0o644); err != nil {
		return false, "", err
	}
	return true, fmt.Sprintf("version %d placed through %d verified envelopes", r.Version, len(steps)), nil
}

// placeBackupFiles places sign.key, recipients.txt and verify.pub where they are absent and never over one that is there: a new server carries
// on the chain by the object's key, and a live key is the live key.
func (h *RealHost) placeBackupFiles(c SecretsConfig, set *SecretsSet) (int, []string, error) {
	var left []string
	n := 0
	keys := make([]string, 0)
	for k := range set.Entries {
		if strings.HasPrefix(k, "backup/") {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	for _, k := range keys {
		base := strings.TrimPrefix(k, "backup/")
		mode := os.FileMode(0o644)
		switch base {
		case "sign.key":
			mode = 0o600
		case "recipients.txt", "verify.pub":
		default:
			left = append(left, k)
			continue
		}
		if err := os.MkdirAll(c.Conf, 0o755); err != nil {
			return n, left, err
		}
		root, err := os.OpenRoot(c.Conf)
		if err != nil {
			return n, left, err
		}
		_, lerr := root.Lstat(base)
		switch {
		case lerr == nil: // present: never overwritten
		case errors.Is(lerr, os.ErrNotExist):
			if err := writeRooted(root, base, set.Entries[k], mode); err != nil {
				root.Close()
				return n, left, fmt.Errorf("backup/%s could not be placed: %w", base, err)
			}
			n++
		default:
			root.Close()
			return n, left, lerr
		}
		root.Close()
	}
	return n, left, nil
}

// checkGrants prints `policy` or `catalog` when the installed root's grant for that role names no key that is now on disk (P6 9.3 left the check
// out): 10.6 or P6 4.2 cures it.
func (h *RealHost) checkGrants(c SecretsConfig) {
	root, err := trust.ReadRootFile(filepath.Join(c.Trust, trust.RootFile))
	if err != nil {
		h.say("secrets: no installed root, so the grants of policy and catalog were not checked")
		return
	}
	for _, g := range []struct {
		name string
		role signv1.Role
	}{{"policy", signv1.Role_ROLE_POLICY}, {"catalog", signv1.Role_ROLE_CATALOG}} {
		b, err := os.ReadFile(filepath.Join(c.Dir, g.name+"_key"))
		if err != nil {
			h.say("secrets: %s: the key file is not there, so the root's grant was not checked", g.name)
			continue
		}
		priv, perr := trust.ParsePrivate(b)
		clear(b)
		if perr != nil {
			h.say("secrets: %s: the key file does not read, so the root's grant was not checked", g.name)
			continue
		}
		pub := trust.PublicOf(priv)
		clear(priv)
		if !trust.GrantHas(root, g.role, pub) {
			h.say("secrets: %s: the installed root's grant names no key that is on this server: see p7-admin-ops 10.6 or p6-ops 4.2", g.name)
		}
	}
}

func (c Config) writer() (*catalog.Writer, error) {
	if c.Writer != nil {
		return c.Writer, nil
	}
	if c.OpenWriter == nil {
		return nil, errors.New("no catalog writer is wired")
	}
	return c.OpenWriter()
}

// seedServerCatalog gives the repository of this server the verified catalog of --repo when it has none (copyCatalog), whatever the secrets mode is. It runs
// as the first act of step 3, before the WAL drain: the drain appends its lines to the repository of this server, and with the directory moved aside or empty it
// would fail (no catalog to list, no system identifier to sign with), or, if it wrote the first line itself, make a chain that starts at nothing and that the
// copy then takes for the server's own (C1R-R2-3, C1R-SEC-r2-1). It also runs in the live secrets mode, where the placing returns early, so the writer of step
// 10 never meets an empty catalog.
func (c Config) seedServerCatalog(lines []catalog.Line) error {
	// Under --last the chain of this server must be the verified one. copyCatalog leaves a repository that has files and no marker alone as "the server's own
	// chain", which is right for a run that goes on after its own seed and for the live server, and wrong for a repository where something wrote a first line
	// since the operator emptied it (the per-minute WAL run does, with no host lock): that chain starts at nothing, the restore would sign on it, and the off-site
	// pull refuses it from then on, with nothing said (C1R-SEC-r3-1). So the files it holds must begin with the verified lines (this run's own seed, followed by
	// what its drain appended); anything else stops the run here, before the data moves.
	if c.Last != "" && c.ServerRepo != "" && c.ServerRepo != c.Repo {
		own, err := HoldsOwnCatalog(c.ServerRepo)
		if err != nil {
			return err
		}
		if own {
			if err := serverChainStartsWith(c.ServerRepo, lines); err != nil {
				return err
			}
		}
	}
	_, dropped, err := copyCatalog(c.Repo, c.ServerRepo, lines, c.Last != "")
	if err != nil {
		return fmt.Errorf("the catalog could not be copied into this server's repository: %w", err)
	}
	if dropped > 0 && c.Out != nil {
		fmt.Fprintf(c.Out, "the catalog copy stops at the --last line: %d rows after it were left out and are not on this server\n", dropped)
	}
	return nil
}

// placeSecrets is the secrets half of step 4. The mode is read from the disk each time; a new server saves the flag word `secrets` first, so a run
// killed after the first file went in reads the next time that a file exists and still replaces (the mode of a repeat is `replace`, the same work).
func (c Config) placeSecrets(ctx context.Context, s *State, lines []catalog.Line) error {
	sp, ok := c.Host.(SecretsPlacer)
	if !ok {
		return nil
	}
	mode, missing, err := sp.SecretsMode(ctx, *s)
	if err != nil {
		return err
	}
	if mode == SecretsLive {
		if len(missing) > 0 {
			return fmt.Errorf("secret files the Compose file names are missing or empty (%s): run with --secrets", strings.Join(missing, ", "))
		}
		return nil
	}
	if !hasFlag(s.Flags, "secrets") {
		s.Flags = append(s.Flags, "secrets")
		if err := Save(Path(c.Ops), *s); err != nil {
			return err
		}
	}
	// The copy normally ran at the start of step 3 (seedServerCatalog) and is a no-op here; it stays as the repeat that a run killed in the middle of the
	// copy finishes by its marker, and for a state that an older run left (a server that has its own chain is skipped, C1R-6).
	if err := c.seedServerCatalog(lines); err != nil {
		return err
	}
	pl, err := sp.PlaceSecrets(ctx, *s, mode)
	if err != nil {
		return err
	}
	s.Secrets, s.SecretsLine = true, pl.Line
	return Save(Path(c.Ops), *s)
}

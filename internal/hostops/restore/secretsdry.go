package restore

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
)

// composeEnvKeys are the keys that the release's .env.example and profile files name (the only keys of the object's compose.env that are applied), and among
// them the keys a profile file sets: memory limits and buffers sized for the host the object came from.
func composeEnvKeys(rel string) (allowed, profileKeys map[string]bool, err error) {
	allowed, profileKeys = map[string]bool{}, map[string]bool{}
	dir := filepath.Join(rel, "deploy", "compose")
	files := []string{filepath.Join(dir, ".env.example")}
	if ents, err := os.ReadDir(filepath.Join(dir, "profiles")); err == nil {
		for _, e := range ents {
			if strings.HasSuffix(e.Name(), ".env") {
				files = append(files, filepath.Join(dir, "profiles", e.Name()))
			}
		}
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			return nil, nil, errors.New("the release's .env.example or a profile file does not read")
		}
		isProfile := strings.Contains(filepath.ToSlash(f), "/profiles/")
		for _, ln := range strings.Split(string(b), "\n") {
			if m := envLineKeyRe.FindStringSubmatch(ln); m != nil {
				allowed[m[1]] = true
				if isProfile {
					profileKeys[m[1]] = true
				}
			}
		}
	}
	return allowed, profileKeys, nil
}

// SecretsDryRun is the part of the placing that can refuse, run before anything stops (step 1, R3-6): a refusal found in step 4 comes after the data was moved
// aside, with `restore abort` refused and the services down. It reads the object, the release's Compose file, `.env.example` and the profile files, merges every kek
// file in memory against the one on this server (a key number with other bytes is the refusal), and checks that the three places that are written can be written
// (a probe file in the nearest directory that exists). It writes nothing that stays, and returns every conflict it found, so the operator sees them together.
func (h *RealHost) SecretsDryRun(ctx context.Context, mode SecretsMode) ([]string, error) {
	if mode == SecretsLive {
		return nil, nil
	}
	c := h.secretsCfg()
	if c.Open == nil {
		return nil, errors.New("no secrets object is wired")
	}
	set, _, err := c.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer set.Wipe()
	var problems []string
	if _, err := composeSecretNames(filepath.Join(c.ReleaseDir(), "deploy", "compose", "docker-compose.yml")); err != nil {
		problems = append(problems, "the release's Compose file: "+err.Error())
	}
	if _, ok := set.Entries["compose.env"]; ok {
		if _, _, err := composeEnvKeys(c.ReleaseDir()); err != nil {
			problems = append(problems, err.Error())
		}
	}
	for k, obj := range set.Entries {
		base, ok := strings.CutPrefix(k, "secrets/")
		if !ok || !kekOK(base) || !secretNameRe.MatchString(base) {
			continue
		}
		live, rerr := os.ReadFile(filepath.Join(c.Dir, base))
		if rerr != nil {
			continue // not there: written as the object has it
		}
		merged, _, merr := mergeKekFile(strings.TrimPrefix(base, "kek_"), obj.Reveal(), live)
		clear(live)
		clear(merged)
		if merr != nil {
			problems = append(problems, merr.Error())
		}
	}
	for _, dir := range []string{c.Dir, filepath.Dir(c.ComposeEnv), c.Trust} {
		if err := probeWritable(dir); err != nil {
			problems = append(problems, fmt.Sprintf("%s cannot be written", dir))
		}
	}
	return problems, nil
}

// probeWritable creates and removes one file in dir, or in the nearest ancestor that exists when dir is not made yet (a new server).
func probeWritable(dir string) error {
	for {
		fi, err := os.Stat(dir)
		if err == nil {
			if !fi.IsDir() {
				return errors.New("not a directory")
			}
			f, err := os.CreateTemp(dir, ".probe-")
			if err != nil {
				return err
			}
			name := f.Name()
			_ = f.Close()
			return os.Remove(name)
		}
		parent := filepath.Dir(dir)
		if parent == dir || !os.IsNotExist(err) {
			return err
		}
		dir = parent
	}
}

// keepLiveSigningKey decides the replace-mode placing of policy_key and catalog_key (C1R-SEC-r3-4). The object may be older than a rotation of 10.6, or an
// offline copy given with --repo. Its key is then one that the installed root no longer grants, and writing it over the live key makes the hub sign heads that
// every node refuses. So the live key stays when the installed root grants its public half and does not grant the object's; every other case places the
// object's file as before (no live file, no installed root, a root that grants the object's key, a root that grants neither). No key text leaves this function.
func keepLiveSigningKey(c SecretsConfig, name string, obj []byte) bool {
	var role signv1.Role
	switch name {
	case "policy_key":
		role = signv1.Role_ROLE_POLICY
	case "catalog_key":
		role = signv1.Role_ROLE_CATALOG
	default:
		return false
	}
	root, err := trust.ReadRootFile(filepath.Join(c.Trust, trust.RootFile))
	if err != nil {
		return false
	}
	live, err := os.ReadFile(filepath.Join(c.Dir, name))
	if err != nil {
		return false
	}
	lp, lerr := trust.ParsePrivate(live)
	clear(live)
	if lerr != nil {
		return false
	}
	livePub := trust.PublicOf(lp)
	clear(lp)
	if !trust.GrantHas(root, role, livePub) {
		return false
	}
	op, oerr := trust.ParsePrivate(obj)
	if oerr != nil {
		return true // the object's key does not read: it cannot replace a key that the root grants
	}
	objPub := trust.PublicOf(op)
	clear(op)
	return !trust.GrantHas(root, role, objPub)
}

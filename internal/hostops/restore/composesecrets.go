package restore

import (
	"errors"
	"os"
	"path"
	"regexp"
	"sort"

	"gopkg.in/yaml.v3"
)

// composeSecretNames are the secret files the release's Compose file names: the base name of each `file:` under its top-level `secrets:`
// (`${CTRLZ_SECRETS_DIR:-../../secrets}/pg_superuser_password` is `pg_superuser_password`). The restore places exactly these, plus the
// kek_<domain> files of known domains, and prints whatever else an object holds (9.13 item 17). The file is the release's own, read as text;
// nothing in it is run.
var secretNameRe = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)

const maxComposeFile = 4 << 20

// emptyByDesign says whether the file is one of the secret files that scripts/gen-secrets.sh makes EMPTY on purpose (an empty spool_key_prev means no rotation is going on,
// an empty egress_proxy means no proxy). They are present when they exist, and the object holds them as zero-byte entries that are placed as
// zero-byte files. Every other empty secret file is a fault (C1R-2).
func emptyByDesign(name string) bool { return name == "spool_key_prev" || name == "egress_proxy" }

func composeSecretNames(composeFile string) ([]string, error) {
	f, err := os.Open(composeFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if st.Size() > maxComposeFile {
		return nil, errors.New("the Compose file is over its size limit")
	}
	var doc struct {
		Secrets map[string]struct {
			File string `yaml:"file"`
		} `yaml:"secrets"`
	}
	if err := yaml.NewDecoder(f).Decode(&doc); err != nil {
		return nil, errors.New("the Compose file does not read")
	}
	seen := map[string]bool{}
	for _, s := range doc.Secrets {
		if s.File == "" {
			continue
		}
		base := path.Base(s.File)
		if !secretNameRe.MatchString(base) {
			return nil, errors.New("the Compose file names a secret file that is not a plain name")
		}
		seen[base] = true
	}
	if len(seen) == 0 {
		return nil, errors.New("the Compose file names no secret file")
	}
	out := make([]string, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

// composeServiceSecrets are the secret file names that one Compose service lists under its own `secrets:` (a string, or a map with `source:`), each as the
// base name of the top-level entry's `file:`. The rehearsal's one-off gets exactly these and no other file of the object (9.13 item 17): a service that needs
// no key must not see one (R3-4).
func composeServiceSecrets(composeFile, service string) (map[string]bool, error) {
	f, err := os.Open(composeFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if st, err := f.Stat(); err != nil || st.Size() > maxComposeFile {
		return nil, errors.New("the Compose file cannot be read or is over its size limit")
	}
	var doc struct {
		Services map[string]struct {
			Secrets []any `yaml:"secrets"`
		} `yaml:"services"`
	}
	if err := yaml.NewDecoder(f).Decode(&doc); err != nil {
		return nil, errors.New("the Compose file does not read")
	}
	svc, ok := doc.Services[service]
	if !ok {
		return nil, errors.New("the Compose file has no such service")
	}
	out := map[string]bool{}
	for _, s := range svc.Secrets {
		switch v := s.(type) {
		case string:
			out[v] = true
		case map[string]any:
			if src, ok := v["source"].(string); ok {
				out[src] = true
			}
		}
	}
	return out, nil
}

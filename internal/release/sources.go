// Package release is the builder behind ctrlz-release (p6-ops 9.1, 9.2): the registry of outside
// inputs, the fetch of each one under its announcement and hash, the build of a bundle directory with
// its unsigned manifest, the pack of a signed manifest and that directory into a .ctrlz file, and the
// generated release.yml that lets the stack start from loaded image archives and never pull.
//
// It holds no key and signs nothing: the owner signs offline (4.1), and Pack only proves that what was
// signed is what the directory holds. It starts no process either. The two steps that need a container
// runtime (pull and save of the images) are in scripts/release-images.sh, because the repository lets
// only internal/deploy name a container command in Go (internal/lint TestGoRunsNoContainerCommandOutsideDeploy)
// and this package is shipped code. Nothing here runs on the server.
package release

import (
	"bytes"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"time"

	"gopkg.in/yaml.v3"
)

// MaxInputSize bounds one outside input. The largest real one is a few hundred MiB (the Xray release and
// the .deb of a database client); a pin that says more is a typo or an attack on the build machine's disk.
const MaxInputSize = 4 << 30

// maxSourcesFile bounds sources.yaml itself.
const maxSourcesFile = 256 << 10

var (
	// ErrSources is a registry file that does not parse or breaks a rule of Validate.
	ErrSources = errors.New("release: sources.yaml is not valid")
	// ErrNotAnnounced is an input with no announcement: fixed rule 4 says the owner is told before a first
	// fetch, so the builder fetches nothing until the orchestrator has written the date.
	ErrNotAnnounced = errors.New("release: the input has no announced date, so nothing is fetched")
	// ErrNotPinned is an announced file input with no size and hash: Pin makes them, Fetch needs them.
	ErrNotPinned = errors.New("release: the input has no pinned size and SHA-256 yet; run pin first")
	// ErrAlreadyPinned is a pin of an input that is pinned: a changed upstream is found by Fetch failing,
	// and the pin is changed by a reviewed edit of the file, never by a tool that overwrites it.
	ErrAlreadyPinned = errors.New("release: the input is pinned already")
)

// Source kinds.
const (
	// KindFile is a file at an https address, pinned by size and SHA-256.
	KindFile = "file"
	// KindImage is a container image of docker-compose.yml, which pins it by digest itself; this entry only
	// carries its licence and its announcement, so the pin has one place.
	KindImage = "image"
)

// Source is one outside input of a release.
type Source struct {
	Name    string `yaml:"name"`
	Kind    string `yaml:"kind"`
	URL     string `yaml:"url"`
	Service string `yaml:"service"`
	Licence string `yaml:"licence"`
	Size    int64  `yaml:"size"`
	SHA256  string `yaml:"sha256"`
	// Announced is the day the orchestrator told the owner about this input (YYYY-MM-DD).
	Announced string `yaml:"announced"`
	// Version and LatestURL let `check` say that upstream has a newer release: the answer at LatestURL is
	// JSON with a tag_name, as the GitHub releases API gives.
	Version   string `yaml:"version"`
	LatestURL string `yaml:"latest_url"`
	// Feeds says which output the input goes into. It is a note for the reader, except that FeedsPanelDebs
	// marks a file of the panel's debs/, which build panel holds to the pin.
	Feeds string `yaml:"feeds"`
}

// Sources is the registry file.
type Sources struct {
	Inputs []Source `yaml:"inputs"`
}

var (
	nameRe    = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)
	serviceRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	licenceRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+ ()-]{0,63}$`)
	sha256Re  = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// LoadSources reads and validates a registry file.
func LoadSources(path string) (*Sources, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if fi.Size() > maxSourcesFile {
		return nil, fmt.Errorf("%w: over %d bytes", ErrSources, maxSourcesFile)
	}
	b := make([]byte, fi.Size())
	if _, err := readFull(f, b); err != nil {
		return nil, err
	}
	return ParseSources(b)
}

// ParseSources decodes registry text. Unknown fields are refused, so a misspelt `sha256:` is not a silent
// unpinned input.
func ParseSources(b []byte) (*Sources, error) {
	if len(b) > maxSourcesFile {
		return nil, fmt.Errorf("%w: over %d bytes", ErrSources, maxSourcesFile)
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	var s Sources
	if err := dec.Decode(&s); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrSources, err)
	}
	if err := s.Validate(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Validate checks every entry. It does not need an announcement: a registry may hold an input that is not
// announced yet, which Fetch then refuses.
func (s *Sources) Validate() error {
	if len(s.Inputs) == 0 {
		return fmt.Errorf("%w: no inputs", ErrSources)
	}
	seen := map[string]bool{}
	for _, in := range s.Inputs {
		if !nameRe.MatchString(in.Name) {
			return fmt.Errorf("%w: a name is not 1 to 64 of a-z0-9._-", ErrSources)
		}
		if seen[in.Name] {
			return fmt.Errorf("%w: %s is listed twice", ErrSources, in.Name)
		}
		seen[in.Name] = true
		if err := in.validate(); err != nil {
			return fmt.Errorf("%w: %s: %v", ErrSources, in.Name, err)
		}
	}
	return nil
}

func (in Source) validate() error {
	if !licenceRe.MatchString(in.Licence) {
		return errors.New("the licence is missing or is not a short SPDX name")
	}
	if in.Announced != "" {
		if _, err := time.Parse(time.DateOnly, in.Announced); err != nil {
			return errors.New("announced is not a date YYYY-MM-DD")
		}
	}
	if in.LatestURL != "" {
		if err := checkHTTPS(in.LatestURL); err != nil {
			return fmt.Errorf("latest_url: %w", err)
		}
	}
	switch in.Kind {
	case KindFile:
		if err := checkHTTPS(in.URL); err != nil {
			return fmt.Errorf("url: %w", err)
		}
		if in.Service != "" {
			return errors.New("a file input names no service")
		}
		if (in.Size != 0) != (in.SHA256 != "") {
			return errors.New("size and sha256 are pinned together or not at all")
		}
		if in.Size < 0 || in.Size > MaxInputSize {
			return errors.New("size is outside 1 and the input cap")
		}
		if in.SHA256 != "" && !sha256Re.MatchString(in.SHA256) {
			return errors.New("sha256 is not 64 lower-case hex digits")
		}
	case KindImage:
		if !serviceRe.MatchString(in.Service) {
			return errors.New("an image input names the Compose service whose pinned image it is")
		}
		if in.URL != "" || in.Size != 0 || in.SHA256 != "" {
			return errors.New("an image input has no url, size or sha256: docker-compose.yml pins it by digest")
		}
	default:
		return errors.New("kind is file or image")
	}
	return nil
}

// checkHTTPS accepts an https address with a host, and no user, no query secret and no fragment.
func checkHTTPS(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.RawQuery != "" {
		return errors.New("not an https address with a host, and no user, query or fragment")
	}
	return nil
}

// Find returns the input of that name.
func (s *Sources) Find(name string) (Source, bool) {
	for _, in := range s.Inputs {
		if in.Name == name {
			return in, true
		}
	}
	return Source{}, false
}

// Pinned says whether a file input has its size and hash.
func (in Source) Pinned() bool { return in.SHA256 != "" && in.Size > 0 }

// Announcement is nil when the input was announced on a day that has come. A date in the future is a
// refusal too, because the rule is that the owner was told first.
func (in Source) Announcement(now time.Time) error {
	if in.Announced == "" {
		return fmt.Errorf("%w: %s", ErrNotAnnounced, in.Name)
	}
	d, err := time.Parse(time.DateOnly, in.Announced)
	if err != nil {
		return fmt.Errorf("%w: %s: announced is not a date", ErrSources, in.Name)
	}
	if d.After(now.UTC()) {
		return fmt.Errorf("%w: %s is announced for a day that has not come", ErrNotAnnounced, in.Name)
	}
	return nil
}

// readFull reads len(b) bytes: a file that shrank between Stat and read is an error, not a short input.
func readFull(f *os.File, b []byte) (int, error) {
	n := 0
	for n < len(b) {
		k, err := f.Read(b[n:])
		n += k
		if err != nil {
			if n == len(b) {
				return n, nil
			}
			return n, err
		}
	}
	return n, nil
}

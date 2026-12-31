package realrun

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"maps"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/Kup1ng/CtrlZ-Panel/internal/catalog/source"
)

// The pins of the run are a file of their own and are applied to a copy of the registry for one run. Writing them into sources.yaml
// would also turn fetching on in every panel built from it, and the owner's yes of the run is for GitHub Actions alone (D167 item 12).

const (
	// pinWord starts the line of a licence text that looks like the licence the registry declares.
	pinWord = "r1-pin"
	// unpinnableWord starts the line of a text that does not. Such a hash is pinned only when a person who read the text names it
	// (`r1-pin --accept`), so that a swapped licence or a web page never becomes the trusted text by one command.
	unpinnableWord = "r1-unpinnable"
)

var (
	pinRE  = regexp.MustCompile(`(` + pinWord + `|` + unpinnableWord + `) id=(\S+) licence_sha256=([0-9a-f]{64})\s*$`)
	hashRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// Log is what a run printed for pinning, by source id.
type Log struct {
	Pins, Unpinnable map[string]string
}

// ReadLog takes the pin lines out of the log of a run. A log line of a CI job has a time in front, so the word may stand anywhere
// in a line; a line of a printed licence text is skipped, whatever it says. A source that two lines give two hashes is an error.
func ReadLog(r io.Reader) (Log, error) {
	out := Log{Pins: map[string]string{}, Unpinnable: map[string]string{}}
	seen := map[string]string{}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if strings.Contains(sc.Text(), textPrefix) {
			continue
		}
		m := pinRE.FindStringSubmatch(sc.Text())
		if m == nil {
			continue
		}
		word, id, hash := m[1], m[2], m[3]
		if prev, ok := seen[id]; ok && prev != hash {
			return Log{}, fmt.Errorf("realrun: the log gives two licence hashes for %q", id)
		}
		seen[id] = hash
		if word == pinWord {
			out.Pins[id] = hash
		} else {
			out.Unpinnable[id] = hash
		}
	}
	if err := sc.Err(); err != nil {
		return Log{}, fmt.Errorf("realrun: read the log: %w", err)
	}
	if len(seen) == 0 {
		return Log{}, errors.New("realrun: the log has no r1-pin line")
	}
	return out, nil
}

// pinFile is the committed file of the pins, scripts/catalog-r1-pins.yaml.
type pinFile struct {
	Pins map[string]string `yaml:"pins"`
}

// ReadPinFile reads that file. It is read strictly, unlike a log: a line that is not understood must not silently become a source
// with no pin. A file of comments alone holds no pin, which is the state before the first licence run.
func ReadPinFile(b []byte) (map[string]string, error) {
	var f pinFile
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&f); err != nil && !errors.Is(err, io.EOF) {
		return nil, fmt.Errorf("realrun: the pins file: %w", err)
	}
	for id, hash := range f.Pins {
		if !hashRE.MatchString(hash) {
			return nil, fmt.Errorf("realrun: the pins file: %q has no licence hash of 64 hex digits", id)
		}
	}
	if f.Pins == nil {
		f.Pins = map[string]string{}
	}
	return f.Pins, nil
}

// PinFile writes the file, in the order of the ids, so that a new pin is one added line in its diff.
func PinFile(pins map[string]string) []byte {
	var out bytes.Buffer
	out.WriteString("# The licence hashes of the real data run (p6-catalog 17.7), written by `ctrlz-release catalog r1-pin`. Only `catalog r1`\n" +
		"# reads them: they announce nothing to a panel. A person has read each text in the log of the run.\n")
	if len(pins) == 0 {
		out.WriteString("pins: {}\n")
		return out.Bytes()
	}
	out.WriteString("pins:\n")
	for _, id := range slices.Sorted(maps.Keys(pins)) {
		fmt.Fprintf(&out, "  %q: %q\n", id, pins[id])
	}
	return out.Bytes()
}

// Apply returns reg with the pinned sources announced, for this run. Only a source of the owner's table can be pinned.
func Apply(reg *source.Registry, approved []string, pins map[string]string) (*source.Registry, error) {
	for _, id := range slices.Sorted(maps.Keys(pins)) {
		if !slices.Contains(approved, id) {
			return nil, fmt.Errorf("realrun: %q is not an approved source", id)
		}
	}
	out, err := reg.WithPins(pins, ApprovedOn)
	if err != nil {
		return nil, fmt.Errorf("realrun: apply the pins: %w", err)
	}
	return out, nil
}

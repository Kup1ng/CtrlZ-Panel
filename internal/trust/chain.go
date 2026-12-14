package trust

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"google.golang.org/protobuf/proto"
)

// ErrChainDisagrees is a roots/ directory whose newest envelope is not the root in root.json.
var ErrChainDisagrees = errors.New("trust: roots/ does not end at the root in root.json")

// LoadChain reads what NodeConfig.root_chain carries (p6-ops 4.2 step 3): the marshalled Envelope of each version of
// roots/ from 2 up, oldest first, at most the newest MaxChainItems, ending at the version of root.json. Only a run
// that ends at the installed root and has no gap is sent: a node applies envelopes one version at a time, so what sits
// below a gap helps nobody. A directory with no envelope is an empty chain (a root installed at a version above 1 by a
// first install, which no node has to walk to). A file that does not decode, is not a root, carries another version than
// its name or is larger than a node takes fails the load: the hub must not start on a trust directory it reads half of.
func LoadChain(dir string) ([][]byte, error) {
	cur, err := ReadRootFile(filepath.Join(dir, RootFile))
	if err != nil {
		return nil, fmt.Errorf("trust: the installed root.json: %w", err)
	}
	ents, err := os.ReadDir(filepath.Join(dir, RootsDir))
	if err != nil {
		if isNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	type item struct {
		version uint64
		raw     []byte
		equal   bool
	}
	var items []item
	for _, e := range ents {
		name := e.Name()
		if e.IsDir() || !strings.HasSuffix(name, ".json") || strings.HasPrefix(name, ".") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(name, ".json"), 10, 64)
		if err != nil || n < 2 || strconv.FormatUint(n, 10)+".json" != name {
			continue // a name of ours is a number from 2 up; anything else is not part of the chain
		}
		if n > cur.Version {
			// An envelope above root.json is an install that wrote roots/<n>.json and stopped before the rename of root.json
			// (the order of Commit). A hub that starts in that window must come up on the root it has, not refuse to start;
			// running the install again finishes it.
			continue
		}
		rot, err := ReadEnvelopeFile(filepath.Join(dir, RootsDir, name))
		if err != nil {
			return nil, fmt.Errorf("trust: roots/%s: %w", name, err)
		}
		r, err := rootOf(rot)
		if err != nil || r.Version != n {
			return nil, fmt.Errorf("trust: roots/%s is not the envelope of root version %d", name, n)
		}
		raw, err := chainItem(rot)
		if err != nil {
			return nil, fmt.Errorf("trust: roots/%s: %w", name, err)
		}
		items = append(items, item{version: n, raw: raw, equal: proto.Equal(r, cur)})
	}
	if len(items) == 0 {
		return nil, nil
	}
	sort.Slice(items, func(i, j int) bool { return items[i].version < items[j].version })
	last := items[len(items)-1]
	if last.version != cur.Version || !last.equal {
		return nil, ErrChainDisagrees
	}
	// The run that ends at the installed root with no gap.
	start := len(items) - 1
	for start > 0 && items[start-1].version+1 == items[start].version {
		start--
	}
	items = items[start:]
	if len(items) > MaxChainItems {
		items = items[len(items)-MaxChainItems:]
	}
	out := make([][]byte, 0, len(items))
	for _, it := range items {
		out = append(out, it.raw)
	}
	return out, nil
}

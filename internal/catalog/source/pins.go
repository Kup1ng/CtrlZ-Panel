package source

import (
	"fmt"
	"slices"
)

// The two views of a registry that differ from the file only in what is announced. Neither writes sources.yaml: `announced` there is the
// switch of the product (the worker fetches what it names, on its own schedule), so anything that needs another answer for one run or one
// test takes a copy.

// WithPins returns a copy of the registry in which each source of hashes is announced on the day `on` with that licence hash. The real data
// run (17.7) uses it: the owner's yes of that run covers GitHub Actions only, so its pins live in a file of their own and never in the
// registry a panel is built from. A source that already holds another hash is refused, because a changed licence is judged by a person.
func (r *Registry) WithPins(hashes map[string]string, on string) (*Registry, error) {
	out := r.clone()
	for id, hash := range hashes {
		i, ok := out.byID[id]
		if !ok || !out.sources[i].Online() {
			return nil, fmt.Errorf("source: %q is not a source that is fetched", id)
		}
		s := &out.sources[i]
		if s.LicenceSHA256 != "" && s.LicenceSHA256 != hash {
			return nil, fmt.Errorf("source: %q is pinned with another licence hash", id)
		}
		if !hashRE.MatchString(hash) {
			return nil, fmt.Errorf("source: %q: licence_sha256 is not 64 hex digits", id)
		}
		s.LicenceSHA256 = hash
		if s.Announced == "" {
			s.Announced = on
		}
	}
	return out, out.settle()
}

// Unannounced returns a copy of the registry as it is before any source is told to the owner: nothing is fetchable and no licence hash is
// held. Tests that rest on that state read it from here, so that they stay true when the shipped file announces its sources.
func (r *Registry) Unannounced() *Registry {
	out := r.clone()
	for i := range out.sources {
		out.sources[i].Announced, out.sources[i].LicenceSHA256 = "", ""
	}
	return out
}

// clone copies what the two methods above change. The ids and modes are never changed, so they are shared.
func (r *Registry) clone() *Registry {
	out := *r
	out.sources = slices.Clone(r.sources)
	return &out
}

// settle gives each cut its parent's licence hash again, as Parse did, and holds every source to the rules of the file.
func (r *Registry) settle() error {
	for i := range r.sources {
		if s := &r.sources[i]; s.Cut != nil {
			s.LicenceSHA256 = r.sources[r.byID[s.Cut.From]].LicenceSHA256
		}
	}
	for i := range r.sources {
		if err := validate(&r.sources[i], r); err != nil {
			return fmt.Errorf("source %s: %w", r.sources[i].ID, err)
		}
	}
	return nil
}

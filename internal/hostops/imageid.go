package hostops

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path"
	"strings"
)

// ImageIdentity reads the tags of a `docker save` archive and the ids an image of it can have on a host: the config digest (the id
// of the classic image store) and the digest of the top manifest or index (the id the containerd image store reports). The
// installer refuses a tag that is on the host with an id in neither, so a loaded archive never replaces another image under a tag
// (p6-ops 9.2). Only manifest.json and index.json are read, each of at most 1 MiB; layers are skipped.
func ImageIdentity(file string) (tags []string, ids map[string]bool, err error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, nil, err
	}
	defer f.Close()
	ids = map[string]bool{}
	tr := tar.NewReader(f)
	var sawManifest bool
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, nil, err
		}
		if h.Typeflag != tar.TypeReg || h.Size > 1<<20 {
			continue
		}
		switch h.Name {
		case "manifest.json":
			b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err != nil {
				return nil, nil, err
			}
			var ms []struct {
				Config   string   `json:"Config"`
				RepoTags []string `json:"RepoTags"`
			}
			if json.Unmarshal(b, &ms) != nil {
				return nil, nil, errors.New("manifest.json does not decode")
			}
			sawManifest = true
			for _, m := range ms {
				tags = append(tags, m.RepoTags...)
				id := strings.TrimSuffix(path.Base(m.Config), ".json")
				if id != "" && id != "." {
					ids[id] = true
				}
			}
		case "index.json":
			b, err := io.ReadAll(io.LimitReader(tr, 1<<20))
			if err != nil {
				return nil, nil, err
			}
			var ix struct {
				Manifests []struct {
					Digest string `json:"digest"`
				} `json:"manifests"`
			}
			if json.Unmarshal(b, &ix) != nil {
				return nil, nil, errors.New("index.json does not decode")
			}
			for _, m := range ix.Manifests {
				ids[strings.TrimPrefix(m.Digest, "sha256:")] = true
			}
		}
	}
	if !sawManifest || len(tags) == 0 {
		return nil, nil, errors.New("the archive names no tag")
	}
	return tags, ids, nil
}

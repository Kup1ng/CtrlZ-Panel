package release

import (
	"archive/tar"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/Kup1ng/CtrlZ-Panel/internal/trust"
)

// The lab images (p6-ops 9.2 "as built", 11.6) are the Panel image built with -tags ctrlz_lab and the two web
// placeholder images. They carry the label below, in the config of the image, which `docker save` writes into the
// archive. A release that is signed for a real host must never hold one: the lab Panel accepts private node
// addresses that a release refuses, and the placeholders serve a page where the dashboards should be. So the build
// of a release reads the label out of every archive it is about to copy and refuses, and only a builder that is
// itself a lab build (the one the VM lab uses, `go build -tags ctrlz_lab`) lets such an archive through. The tag is
// compiled in (trust.Lab is a constant of the lab file), so no flag or variable of an operator turns the check off.
const labImageLabel = "org.ctrlz.lab"

// builderIsLab is whether this binary is a lab build.
const builderIsLab = trust.Lab

const (
	// labEntryMax bounds one JSON entry read out of an archive. The configs and manifests of an image are a few
	// kilobytes; a history of a thousand layers is still far below it.
	labEntryMax = 4 << 20
	// labTotalMax bounds what is kept in memory for one archive, so a crafted archive of many JSON-looking entries
	// cannot make the build allocate without end.
	labTotalMax = 32 << 20
	// labDepthMax is how deep an OCI index may nest indexes.
	labDepthMax = 4
)

// refuseLabImages returns an error naming the first archive of dir (of the file names given) that holds a lab image,
// unless allowLab. An archive whose image config cannot be found or read is refused too: the check cannot say that it
// holds no lab image, and a real `docker save` always carries the config.
func refuseLabImages(dir string, files []string, allowLab bool) error {
	if allowLab {
		return nil
	}
	for _, name := range files {
		lab, err := archiveHoldsLabImage(filepath.Join(dir, name))
		if err != nil {
			return fmt.Errorf("release: images/%s: %w", name, err)
		}
		if lab {
			return fmt.Errorf("release: images/%s is a lab image (it carries the label %s): a release for a real host takes no lab image, and only a lab build of ctrlz-release builds a lab release", name, labImageLabel)
		}
	}
	return nil
}

// archiveHoldsLabImage reports whether any image config of a `docker save` archive carries the lab label (with any
// value: the label is a marker, and "0" is still a lab image that someone tried to disguise).
func archiveHoldsLabImage(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	blobs, err := smallJSONEntries(f)
	if err != nil {
		return false, err
	}
	configs := map[string]bool{} // entry name of an image config, to be read
	// The classic layout: manifest.json lists each image and the entry of its config.
	if raw, ok := blobs["manifest.json"]; ok {
		var list []struct {
			Config string `json:"Config"`
		}
		if err := json.Unmarshal(raw, &list); err != nil {
			return false, errors.New("manifest.json does not decode")
		}
		for _, e := range list {
			if e.Config == "" {
				return false, errors.New("manifest.json has an image with no config")
			}
			configs[strings.TrimPrefix(e.Config, "./")] = true
		}
	}
	// The OCI layout of a containerd image store: index.json -> manifests -> config, by digest. The blob of a manifest
	// of another platform is not in the archive of a single-platform save, so a missing manifest is skipped; a config
	// that its manifest names and the archive lacks is not.
	if raw, ok := blobs["index.json"]; ok {
		if err := ociConfigs(blobs, raw, configs, 0); err != nil {
			return false, err
		}
	}
	if len(configs) == 0 {
		return false, errors.New("the archive names no image config")
	}
	for name := range configs {
		raw, ok := blobs[name]
		if !ok {
			return false, errors.New("an image config of the archive is not in it")
		}
		var cfg struct {
			Config          struct{ Labels map[string]string } `json:"config"`
			ContainerConfig struct{ Labels map[string]string } `json:"container_config"`
		}
		if err := json.Unmarshal(raw, &cfg); err != nil {
			return false, errors.New("an image config of the archive does not decode")
		}
		if _, lab := cfg.Config.Labels[labImageLabel]; lab {
			return true, nil
		}
		if _, lab := cfg.ContainerConfig.Labels[labImageLabel]; lab {
			return true, nil
		}
	}
	return false, nil
}

// ociConfigs walks an OCI index (or the image manifest it points to) and adds the blob entry of every config it finds.
func ociConfigs(blobs map[string][]byte, raw []byte, into map[string]bool, depth int) error {
	if depth > labDepthMax {
		return errors.New("the OCI index nests too deep")
	}
	var doc struct {
		Manifests []struct {
			Digest string `json:"digest"`
		} `json:"manifests"`
		Config *struct {
			Digest string `json:"digest"`
		} `json:"config"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return errors.New("an OCI index or manifest does not decode")
	}
	if doc.Config != nil {
		name, ok := blobName(doc.Config.Digest)
		if !ok {
			return errors.New("an OCI manifest names a config by a digest of a shape this check does not read")
		}
		into[name] = true
	}
	for _, m := range doc.Manifests {
		name, ok := blobName(m.Digest)
		if !ok {
			return errors.New("an OCI index names a manifest by a digest of a shape this check does not read")
		}
		sub, have := blobs[name]
		if !have {
			continue // another platform, not saved
		}
		if err := ociConfigs(blobs, sub, into, depth+1); err != nil {
			return err
		}
	}
	return nil
}

// blobName is the entry name of a blob in the OCI layout: blobs/<algorithm>/<hex>.
func blobName(digest string) (string, bool) {
	alg, hexv, ok := strings.Cut(digest, ":")
	if !ok || alg == "" || hexv == "" || strings.ContainsAny(alg+hexv, "/\\.") {
		return "", false
	}
	return "blobs/" + alg + "/" + hexv, true
}

// smallJSONEntries reads every regular entry of the tar that starts with '{' or '[' (a config, a manifest, an index;
// a layer is a tar or a gzip stream and never starts so) and is at most labEntryMax long. A JSON-looking entry above
// that, or more than labTotalMax of them together, is an error: it is not something docker writes.
func smallJSONEntries(r io.Reader) (map[string][]byte, error) {
	tr := tar.NewReader(r)
	out := map[string][]byte{}
	total := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return out, nil
		}
		if err != nil {
			return nil, errors.New("the archive is not a readable tar")
		}
		if h.Typeflag != tar.TypeReg || h.Size == 0 {
			continue
		}
		var first [1]byte
		if _, err := io.ReadFull(tr, first[:]); err != nil {
			return nil, errors.New("the archive is not a readable tar")
		}
		if first[0] != '{' && first[0] != '[' {
			continue
		}
		if h.Size > labEntryMax {
			return nil, errors.New("a JSON entry of the archive is larger than an image config can be")
		}
		rest, err := io.ReadAll(io.LimitReader(tr, labEntryMax))
		if err != nil {
			return nil, errors.New("the archive is not a readable tar")
		}
		total += len(rest) + 1
		if total > labTotalMax {
			return nil, errors.New("the JSON entries of the archive are more than an image's configs can be")
		}
		out[strings.TrimPrefix(h.Name, "./")] = append(first[:1:1], rest...)
	}
}

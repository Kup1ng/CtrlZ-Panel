package release

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
)

var (
	// ErrHashMismatch is a download whose size or SHA-256 differs from the pin: the build stops (9.1).
	ErrHashMismatch = errors.New("release: the download differs from its pinned size or SHA-256")
	// ErrFetch is any other failure to get an input: a status, a short body, a redirect off https.
	ErrFetch = errors.New("release: fetch failed")
)

// Fetcher gets outside inputs. Every call checks the announcement first, so no code path reaches the
// network for an input the owner has not been told about (fixed rule 4).
type Fetcher struct {
	// Client is the HTTP client; nil is a client with a long total timeout. Its redirect rule is replaced by
	// https-only in every case.
	Client *http.Client
	// Cache is the directory that holds each fetched input under its SHA-256.
	Cache string
	// Now is the clock the announcement is judged by; nil is the application clock.
	Now func() time.Time
}

func (f *Fetcher) now() time.Time { return appclock.Or(f.Now)() }

// client returns a copy of the configured client whose redirects stay on https. A pinned file is proven by
// its hash wherever it came from, so a redirect to a CDN host (GitHub releases do that) is allowed; a
// redirect to plain http is not, because a pin made by Pin rests on the transport for its first read.
func (f *Fetcher) client() *http.Client {
	c := http.Client{Timeout: 45 * time.Minute}
	if f.Client != nil {
		c = *f.Client
	}
	c.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return fmt.Errorf("%w: too many redirects", ErrFetch)
		}
		if req.URL.Scheme != "https" {
			return fmt.Errorf("%w: a redirect leaves https", ErrFetch)
		}
		return nil
	}
	return &c
}

// Fetch returns the path of the input in the cache, downloading it when the cache has no file with the
// pinned hash. The size cap is the pinned size plus one byte, so a server that sends more is caught without
// storing the excess.
func (f *Fetcher) Fetch(ctx context.Context, in Source) (string, error) {
	if in.Kind != KindFile {
		return "", fmt.Errorf("%w: %s is not a file input", ErrFetch, in.Name)
	}
	if err := in.Announcement(f.now()); err != nil {
		return "", err
	}
	if !in.Pinned() {
		return "", fmt.Errorf("%w: %s", ErrNotPinned, in.Name)
	}
	dst := filepath.Join(f.Cache, in.SHA256)
	if ok, err := cachedMatches(dst, in.SHA256, in.Size); err != nil {
		return "", err
	} else if ok {
		return dst, nil
	}
	// The part file has a name of its own: two runs on one cache would otherwise share one, and the first to
	// finish could rename the half-written file of the other into place.
	part := dst + "." + randomHex() + ".part"
	size, sum, err := f.download(ctx, in, part, in.Size)
	if err != nil {
		_ = os.Remove(part)
		return "", err
	}
	if size != in.Size || sum != in.SHA256 {
		_ = os.Remove(part)
		return "", fmt.Errorf("%w: %s", ErrHashMismatch, in.Name)
	}
	if err := os.Rename(part, dst); err != nil {
		_ = os.Remove(part)
		return "", err
	}
	return dst, nil
}

// Pin downloads an announced, unpinned input and returns what to write into sources.yaml. The first read of
// an input has nothing to be compared with, so this is trust on first use over TLS; the owner who was told
// about the fetch sees the hash in the diff of the file. It keeps nothing: Fetch downloads again and holds
// the result to the pin.
func (f *Fetcher) Pin(ctx context.Context, in Source) (size int64, sum string, err error) {
	if in.Kind != KindFile {
		return 0, "", fmt.Errorf("%w: %s is not a file input", ErrFetch, in.Name)
	}
	if err := in.Announcement(f.now()); err != nil {
		return 0, "", err
	}
	if in.Pinned() {
		return 0, "", fmt.Errorf("%w: %s", ErrAlreadyPinned, in.Name)
	}
	tmp := filepath.Join(f.Cache, "pin-"+randomHex()+".part")
	size, sum, err = f.download(ctx, in, tmp, MaxInputSize)
	_ = os.Remove(tmp)
	return size, sum, err
}

// download writes the body to tmp (a new file) and returns its size and SHA-256. limit is the most it stores.
func (f *Fetcher) download(ctx context.Context, in Source, tmp string, limit int64) (int64, string, error) {
	if err := os.MkdirAll(f.Cache, 0o755); err != nil {
		return 0, "", err
	}
	f.sweepParts()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, in.URL, nil)
	if err != nil {
		return 0, "", fmt.Errorf("%w: %s", ErrFetch, in.Name)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		// The error of the client holds the URL; the name is enough to find the input.
		return 0, "", fmt.Errorf("%w: %s: the request failed", ErrFetch, in.Name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 0, "", fmt.Errorf("%w: %s: status %d", ErrFetch, in.Name, resp.StatusCode)
	}
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o644)
	if err != nil {
		return 0, "", err
	}
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(resp.Body, limit+1))
	cerr := out.Close()
	if err == nil {
		err = cerr
	}
	if err != nil {
		_ = os.Remove(tmp)
		return 0, "", fmt.Errorf("%w: %s: the body could not be read", ErrFetch, in.Name)
	}
	if n > limit {
		_ = os.Remove(tmp)
		return 0, "", fmt.Errorf("%w: %s", ErrHashMismatch, in.Name)
	}
	return n, hex.EncodeToString(h.Sum(nil)), nil
}

// stalePart is how old a part file must be before a later fetch removes it. A run in progress touches its part
// file with every write, so an hour of silence means the run that made it is gone (killed, rebooted).
const stalePart = time.Hour

// sweepParts removes the part files an earlier, killed fetch left in the cache. Each download has a part file
// of its own (so two runs never share one), which also means no run would ever remove another's; without this
// they pile up, each as large as an input can be. Failures are ignored: a part that stays is only disk.
func (f *Fetcher) sweepParts() {
	parts, err := filepath.Glob(filepath.Join(f.Cache, "*.part"))
	if err != nil {
		return
	}
	for _, p := range parts {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() && f.now().Sub(fi.ModTime()) > stalePart {
			_ = os.Remove(p)
		}
	}
}

// cachedMatches says whether path holds the pinned bytes. A cache file with the right name and other bytes
// is removed, not trusted.
func cachedMatches(path, sum string, size int64) (bool, error) {
	fi, err := os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() != size {
		return false, os.Remove(path)
	}
	fh, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer fh.Close()
	h := sha256.New()
	if _, err := io.Copy(h, fh); err != nil {
		return false, err
	}
	if hex.EncodeToString(h.Sum(nil)) != sum {
		return false, os.Remove(path)
	}
	return true, nil
}

func randomHex() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic("release: no random bytes")
	}
	return hex.EncodeToString(b[:])
}

// Newer is an input whose upstream has a release other than the one the registry names.
type Newer struct {
	Name, Have, Latest string
}

// Check asks each announced input that has a latest_url for its newest tag and returns the ones that differ
// from `version`. It only reports (the weekly job of 9.1 never changes a file). An input that is not
// announced is skipped and listed in skipped, so a report says what it did not look at.
func (f *Fetcher) Check(ctx context.Context, s *Sources) (newer []Newer, skipped []string, err error) {
	for _, in := range s.Inputs {
		if in.LatestURL == "" || in.Version == "" {
			continue
		}
		if in.Announcement(f.now()) != nil {
			skipped = append(skipped, in.Name)
			continue
		}
		tag, err := f.latest(ctx, in)
		if err != nil {
			return newer, skipped, err
		}
		if tag != in.Version {
			newer = append(newer, Newer{Name: in.Name, Have: in.Version, Latest: tag})
		}
	}
	return newer, skipped, nil
}

func (f *Fetcher) latest(ctx context.Context, in Source) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, in.LatestURL, nil)
	if err != nil {
		return "", fmt.Errorf("%w: %s", ErrFetch, in.Name)
	}
	resp, err := f.client().Do(req)
	if err != nil {
		return "", fmt.Errorf("%w: %s: the request failed", ErrFetch, in.Name)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("%w: %s: status %d", ErrFetch, in.Name, resp.StatusCode)
	}
	var doc struct {
		Tag string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil || doc.Tag == "" || len(doc.Tag) > 64 {
		return "", fmt.Errorf("%w: %s: the answer has no tag_name", ErrFetch, in.Name)
	}
	return doc.Tag, nil
}

// Package hubinstall serves GET /install/* on the node port (p4-nodes 4.2, 5.1): the files a host needs
// to install a node and enrol it, under the hub's key pin and before it has any identity.
//
// Two classes of request. Static and public: node.sh, ctrlz-verify, root.json and node_ca.pem, which are
// signed or checked by hash in the install command, so anyone may read them. Bundle files, which hold
// the whole node (every package it installs) and are served only to a request that carries a live
// enrolment token (an `Authorization: Bearer` header, which the install script reads from a 0600 file
// and never puts in an argument). Neither class takes a path from the client: a file is found by exact
// lookup of the client's string in the index of its bundle's verified manifest, after manifest.CheckPath,
// and opened through one os.Root on the bundles directory (internal/bundleroot: the worker writes that directory, so no link leaves it and
// a FIFO cannot hang a read), so no client string is joined to a path. root.json is read from the trust directory, never from there.
//
// What the hub does not do here: it does not hash a file it serves. The node verifies every file against
// the manifest it checked against the root it was given, and the hub is not trusted past the pin.
package hubinstall

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"

	"github.com/Kup1ng/CtrlZ-Panel/internal/appclock"
	"github.com/Kup1ng/CtrlZ-Panel/internal/bundleroot"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hublimit"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubnet"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubtoken"
	"github.com/Kup1ng/CtrlZ-Panel/internal/logattr"
)

// Limits of D31 (p4-nodes 5.1).
const (
	StaticPerMinute   = 60
	TokenPerMinute    = 240
	BundleConcurrency = 2
	BundleBytesPerSec = 4 << 20
	// StaticInFlight and StaticPerSource bound the static responses in progress; the rate limit counts starts.
	StaticInFlight  = 32
	StaticPerSource = 4
	// WriteStall is how long one write may wait for the peer, StaticMaxTime and BundleMaxTime how long a whole
	// response may take, and TokenRecheck how often a running bundle download looks at its token again.
	WriteStall    = 30 * time.Second
	StaticMaxTime = 60 * time.Second
	BundleMaxTime = 10 * time.Minute
	TokenRecheck  = 30 * time.Second
	cacheTTL      = 30 * time.Second
	maxCached     = 8
	// maxCandidates is how many version directories newest() tries, highest first, and maxBad how many failed versions are remembered.
	// The worker writes the directory, so neither the list nor the number of failing manifests is the operator's (O2b-r2-1).
	maxCandidates = 8
	maxBad        = 64
	// maxChecks is how many manifests the hub reads and verifies at once. A manifest that is not remembered (new, or rewritten) costs up to
	// maxEnvelope of reading plus a decode and two signature checks, and the worker may rewrite files as fast as it likes, so the cost is
	// capped in parallel as well as in number (O2b-r4-2). A request waits up to checkWait for a place; one that finds none is answered ErrBusy,
	// never as a manifest that failed a check (O2b-r1-2.1).
	maxChecks   = 4
	checkWait   = 2 * time.Second
	maxRoot     = 1 << 20
	maxEnvelope = manifest.MaxEnvelope
)

// The files of a node bundle the static routes serve (they are listed in the manifest like any other).
const (
	NodeScriptPath = "packaging/install/node.sh"
	VerifyPath     = "bin/ctrlz-verify"
)

// TokenChecker says whether an enrolment token is live. The hub passes the enrollment pool's store.
type TokenChecker interface {
	HubTokenLive(ctx context.Context, hash []byte) (bool, error)
}

// Config builds a Handler.
type Config struct {
	// BundlesDir holds the <kind>/<version>/ directories (/srv/ctrlz/bundles). The worker writes it, so it is read through one os.Root and
	// never holds the root (p6-ops 3.3, 6.2 item 8).
	BundlesDir string
	// TrustDir holds root.json (/etc/ctrlz/trust, root-owned and mounted read-only). The root is the trust anchor of every new node, so it
	// comes only from a directory no container writes: from the bundles directory a compromised worker could name the root a node pins.
	TrustDir  string
	NodeCAPEM []byte
	Tokens    TokenChecker
	Now       func() time.Time
	Log       *slog.Logger
	// DenyRootKeys are key ids (hex) a production root must not hold: the lab test root's.
	DenyRootKeys []string
}

// Handler is the http.Handler of /install/.
type Handler struct {
	cfg        Config
	static     *hublimit.Keyed
	tokened    *hublimit.Keyed
	slots      *hublimit.Slots
	staticOpen *hublimit.Slots
	staticSrc  *hublimit.Counts
	bytes      *hublimit.Keyed
	// bundleTree and trustTree read the two directories above; neither holds a descriptor (see internal/bundleroot).
	bundleTree *bundleroot.Tree
	trustTree  *bundleroot.Tree
	mu         sync.Mutex
	rootAt     stamp
	root       *signv1.Root
	rootJSON   []byte
	bundles    map[bkey]*cachedBundle
	// bad remembers for cacheTTL a version whose manifest was read and failed a check, so a directory the worker filled with garbage costs one
	// verification in that time and not one for each request.
	bad     map[bkey]stamp  // keyed on the state of the failing file as well as the version (O2b-r3-2, O2b-r4-2)
	checks  *hublimit.Slots // concurrent manifest reads and verifications, maxChecks
	reads   atomic.Uint64   // manifests read from the tree, so a test can pin what a remembered failure costs
	wait    time.Duration   // how long bundle() waits for a place in checks: checkWait, shorter in a test
	recheck time.Duration
	// busyLooks counts the looks that found every place taken, so a test waits on that condition and not on a time.
	busyLooks atomic.Uint64
}

// stamp is a time in a type of its own: a struct that holds a mutex and a time.Time reads to the cache lint
// as a hand-written cache, and the handler's copies of root.json and the bundles are read-through ones.
type stamp struct {
	t time.Time
	// key is set on a failed-manifest memory only: what was failing.
	key failKey
}

// failKey is what a failed manifest is remembered by: the state of the file as fstat shows it (identity, size, modification and change
// time, which the worker that writes the file cannot set back) and a hash of the root it failed against, since a root that was replaced may
// accept the same bytes. It is known after one open and one fstat, before a byte of the manifest is read, which is what keeps a directory of
// garbage from costing a read for each request (O2b-r4-2).
type failKey struct {
	file bundleroot.Stamp
	root [sha256.Size]byte
}

type cachedBundle struct {
	at    time.Time
	m     *signv1.Manifest
	sizes map[string]uint64 // exact lookup: path to the signed size, built from a manifest NewIndex accepted
	raw   []byte            // manifest.json as stored, which the manifest route serves
}

// New builds the handler.
func New(cfg Config) *Handler {
	if cfg.Now == nil {
		cfg.Now = appclock.Now
	}
	return &Handler{
		cfg:        cfg,
		bundleTree: bundleroot.New(cfg.BundlesDir),
		trustTree:  bundleroot.New(cfg.TrustDir),
		static:     hublimit.NewKeyed(StaticPerMinute/60.0, StaticPerMinute, cfg.Now),
		tokened:    hublimit.NewKeyed(TokenPerMinute/60.0, TokenPerMinute, cfg.Now),
		slots:      hublimit.NewSlots(BundleConcurrency),
		staticOpen: hublimit.NewSlots(StaticInFlight),
		staticSrc:  hublimit.NewCounts(StaticPerSource),
		bytes:      hublimit.NewKeyed(BundleBytesPerSec, 2*BundleBytesPerSec, cfg.Now),
		bundles:    make(map[bkey]*cachedBundle),
		bad:        make(map[bkey]stamp),
		checks:     hublimit.NewSlots(maxChecks),
		wait:       checkWait,
		recheck:    TokenRecheck,
	}
}

func notFound(w http.ResponseWriter) { http.Error(w, "not found", http.StatusNotFound) }

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		notFound(w)
		return
	}
	id := hubnet.IdentityFrom(r.Context())
	src := hublimit.NetKey(id.Source)
	p := strings.TrimPrefix(r.URL.Path, "/install/")
	switch {
	case p == "node.sh", p == "ctrlz-verify":
		if !h.static.Allow(src) {
			tooMany(w)
			return
		}
		rel, ok := h.enterStatic(w, src)
		if !ok {
			return
		}
		defer rel()
		h.serveNewest(w, r, p)
	case p == "root.json":
		if !h.static.Allow(src) {
			tooMany(w)
			return
		}
		rel, ok := h.enterStatic(w, src)
		if !ok {
			return
		}
		defer rel()
		armWrite(w)
		h.serveRoot(w)
	case p == "node_ca.pem":
		if !h.static.Allow(src) {
			tooMany(w)
			return
		}
		rel, ok := h.enterStatic(w, src)
		if !ok {
			return
		}
		defer rel()
		armWrite(w)
		w.Header().Set("Content-Type", "application/x-pem-file")
		w.Header().Set("Content-Length", strconv.Itoa(len(h.cfg.NodeCAPEM)))
		_, _ = w.Write(h.cfg.NodeCAPEM)
	case strings.HasPrefix(p, "bundle/"):
		h.serveBundle(w, r, strings.TrimPrefix(p, "bundle/"), src)
	default:
		notFound(w)
	}
}

func tooMany(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "15")
	http.Error(w, "slow down", http.StatusTooManyRequests)
}

// ---------------------------------------------------------------------------------------------------
// root.json and the bundles' manifests.

// loadRoot reads root.json, which is a protojson Root, and keeps it for cacheTTL.
func (h *Handler) loadRoot() (*signv1.Root, []byte, error) {
	h.mu.Lock()
	now := h.cfg.Now()
	if h.root != nil && now.Sub(h.rootAt.t) < cacheTTL {
		root, b := h.root, h.rootJSON
		h.mu.Unlock()
		return root, b, nil
	}
	h.mu.Unlock()
	// No file I/O under the mutex: a read that stalls must not queue every request behind it. Two requests that miss the cache together
	// both read the file and the later store wins, which is harmless.
	b, err := h.trustTree.ReadFile("root.json", maxRoot)
	if err != nil {
		return nil, nil, err
	}
	root := &signv1.Root{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, root); err != nil {
		return nil, nil, errors.New("hubinstall: root.json does not decode")
	}
	if err := checkRootKeys(root, h.cfg.DenyRootKeys); err != nil {
		return nil, nil, err
	}
	h.mu.Lock()
	h.root, h.rootJSON, h.rootAt = root, b, stamp{t: now}
	h.mu.Unlock()
	return root, b, nil
}

// checkRootKeys refuses a root that holds a denied key id (the lab test root, in production).
func checkRootKeys(root *signv1.Root, deny []string) error {
	for _, k := range root.GetKeys() {
		id := hex.EncodeToString(k.GetKeyId())
		for _, d := range deny {
			if id == d {
				return errors.New("hubinstall: root.json holds a test key")
			}
		}
	}
	return nil
}

// bkey names one bundle: the manifest of a kind and version is checked, remembered and refused apart from every other.
type bkey struct {
	kind    signv1.Kind
	version uint64
}

// kindDir is the directory of a kind under the bundles tree, and "" for a kind the hub serves no file of (p6-ops 7.1: the six that a node may
// fetch; services and filters are never among them, a services bundle holds the never-proxied list in plain text, D42).
func kindDir(k signv1.Kind) string {
	switch k {
	case signv1.Kind_KIND_NODE:
		return "node"
	case signv1.Kind_KIND_GEOIP:
		return "geoip"
	case signv1.Kind_KIND_DNSROOT:
		return "dnsroot"
	case signv1.Kind_KIND_XRAY:
		return "xray"
	case signv1.Kind_KIND_UNBOUND:
		return "unbound"
	case signv1.Kind_KIND_OS_DEBS:
		return "os_debs"
	}
	return ""
}

// bundleFile is the path of a file of a bundle under the bundles directory, for the tree to open. The kind has been through kindDir.
func bundleFile(kind signv1.Kind, version uint64, rel string) string {
	return kindDir(kind) + "/" + strconv.FormatUint(version, 10) + "/" + rel
}

// nodeFile is bundleFile for the node kind, the one the install door serves.
func nodeFile(version uint64, rel string) string {
	return bundleFile(signv1.Kind_KIND_NODE, version, rel)
}

// bundle loads and verifies the manifest of node bundle version: its signature against the root's
// bundle grant before it is parsed (manifest.VerifyManifest), and the version it says against the
// directory it is in. A manifest that was read and failed a check is remembered for cacheTTL, keyed on the state of the file (fstat: identity,
// size, modification and change time) and on the root; the worker writes the directory, so a flood of garbage manifests would otherwise
// be read and verified again on every request (O2b-r2-1). The key is known after one open and one fstat, so an unchanged failing file
// costs no read at all, while a manifest that has been replaced misses the memory and is verified at once, which keeps nodeadmin, which
// checks every time, from naming a bundle the hub would skip (O2b-r3-2). A file that is missing or unreadable is not remembered, since
// that costs one failed open. The reads that do happen share maxChecks places.
func (h *Handler) bundle(version uint64) (*cachedBundle, error) {
	return h.bundleOf(signv1.Kind_KIND_NODE, version)
}

// bundleOf is bundle for any kind a node may fetch. The manifest is verified for that kind, so a manifest of another kind placed in the directory
// does not verify, and a data kind's file list is held to its closed list (manifest.CheckNodeFiles) before the first file is named.
func (h *Handler) bundleOf(kind signv1.Kind, version uint64) (*cachedBundle, error) {
	if kindDir(kind) == "" {
		return nil, ErrNoFile
	}
	key := bkey{kind, version}
	h.mu.Lock()
	if c := h.bundles[key]; c != nil && h.cfg.Now().Sub(c.at) < cacheTTL {
		h.mu.Unlock()
		return c, nil
	}
	h.mu.Unlock()
	root, rootJSON, err := h.loadRoot()
	if err != nil {
		return nil, err
	}
	f, st, err := h.bundleTree.OpenFile(bundleFile(kind, version, "manifest.json"))
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fk := failKey{file: bundleroot.StampOf(st), root: sha256.Sum256(rootJSON)}
	h.mu.Lock()
	now := h.cfg.Now()
	if b, ok := h.bad[key]; ok && b.key == fk && now.Sub(b.t) < cacheTTL {
		h.mu.Unlock()
		return nil, errors.New("hubinstall: the manifest failed a check a moment ago")
	}
	h.mu.Unlock()
	release, ok := h.takeCheck()
	if !ok {
		// Not a verdict on the manifest: a caller that took this for "does not verify" would skip to an older bundle (newest) or say
		// "no such file" of a valid one (OpenBundleFile), both wrong while the busy moment lasts (O2b-r1-2.1).
		return nil, ErrBusy
	}
	defer release()
	raw, err := bundleroot.ReadOpen(f, st, maxEnvelope)
	h.reads.Add(1)
	if err != nil {
		return nil, err
	}
	c, remember, err := h.checkBundle(raw, root, kind, version)
	h.mu.Lock()
	defer h.mu.Unlock()
	if err != nil {
		if remember {
			if len(h.bad) >= maxBad {
				clear(h.bad)
			}
			h.bad[key] = stamp{t: now, key: fk}
		} else {
			delete(h.bad, key)
		}
		return nil, err
	}
	delete(h.bad, key)
	if len(h.bundles) >= maxCached {
		clear(h.bundles)
	}
	h.bundles[key] = c
	return c, nil
}

// busyError is the answer of a request that found no place to check a manifest. Busy() lets a caller that does not import this
// package (hubxfer) tell it from "no such file" and answer Unavailable, which a node retries.
type busyError string

func (e busyError) Error() string { return string(e) }
func (busyError) Busy() bool      { return true }

// ErrBusy is returned by OpenBundleFile, and by bundle() inside, when every place of checks stayed taken for the wait. It says nothing
// about the manifest.
// It is a constant of a string type and not a variable, so it carries Busy() and is still a sentinel that nothing can reassign.
const ErrBusy = busyError("hubinstall: too many manifests are being checked")

// takeCheck waits up to h.wait for a place. A check takes milliseconds, so the wait turns the burst at the end of a cache entry
// (many requests missing together) into a short queue, and only a worker that keeps every place busy makes a request give up.
func (h *Handler) takeCheck() (func(), bool) {
	// The common case is a free place: take it before a timer and a ticker are allocated for a wait that is not needed (O2b-r1-1.2).
	if release, ok := h.checks.Try(); ok {
		return release, true
	}
	h.busyLooks.Add(1)
	// A timer and a ticker, not two readings of the machine's clock: h.cfg.Now is frozen or moved by hours in tests, which would make a
	// wait measured on it never end or end at once, and the one-clock rule keeps the rest of the package off the machine's clock.
	timer := time.NewTimer(h.wait)
	defer timer.Stop()
	tick := time.NewTicker(5 * time.Millisecond)
	defer tick.Stop()
	for {
		select {
		case <-timer.C:
			return nil, false
		case <-tick.C:
		}
		if release, ok := h.checks.Try(); ok {
			return release, true
		}
		h.busyLooks.Add(1)
	}
}

// checkBundle checks the manifest bytes; remember is true when they failed a check that more time cannot change. A manifest dated in
// the future (a clock a little behind the signer's) passes once the clock catches up, so it is checked again on every request.
func (h *Handler) checkBundle(raw []byte, root *signv1.Root, kind signv1.Kind, version uint64) (c *cachedBundle, remember bool, err error) {
	env := &signv1.Envelope{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(raw, env); err != nil {
		return nil, true, errors.New("hubinstall: the manifest does not decode")
	}
	m, err := manifest.VerifyManifest(env, root, kind, h.cfg.Now().Unix())
	if err != nil {
		return nil, true, errors.New("hubinstall: the manifest does not verify")
	}
	if err := manifest.CheckManifestFresh(m, h.cfg.Now().Unix(), 0); err != nil {
		return nil, !errors.Is(err, manifest.ErrFuture), errors.New("hubinstall: the manifest is expired or not yet valid")
	}
	if m.GetVersion() != version {
		return nil, true, errors.New("hubinstall: the manifest is for another version")
	}
	if _, err := manifest.NewIndex(m); err != nil {
		return nil, true, errors.New("hubinstall: the manifest has no usable index")
	}
	// A data kind lists only the files of its closed list (a signed geoip manifest that names other files gives no byte of another file), and
	// the check is the one the agent makes before its first file call (p6-ops 4.3).
	if err := manifest.CheckNodeFiles(m); err != nil {
		return nil, true, errors.New("hubinstall: the manifest lists a file its kind may not")
	}
	sizes := make(map[string]uint64, len(m.GetFiles()))
	for _, f := range m.GetFiles() {
		sizes[f.GetPath()] = f.GetSize()
	}
	return &cachedBundle{at: h.cfg.Now(), m: m, sizes: sizes, raw: raw}, false, nil
}

// newest is the highest version directory under bundles/node whose manifest verifies. It tries at most maxCandidates directories,
// highest first: a worker that plants more failing ones than that has made the install unavailable, which it could do with eight, and
// the hub spends no more on it.
func (h *Handler) newest() (uint64, *cachedBundle, error) {
	ents, err := h.bundleTree.ReadDir("node")
	if err != nil {
		return 0, nil, err
	}
	var vs []uint64
	for _, e := range ents {
		if v, ok := parseVersion(e.Name()); ok && e.IsDir() {
			vs = append(vs, v)
		}
	}
	// Highest first: a newer directory whose manifest does not verify (a half-copied release) is skipped,
	// not served and not allowed to hide the one below it.
	slices.SortFunc(vs, func(a, b uint64) int { return cmp.Compare(b, a) })
	for _, v := range vs[:min(len(vs), maxCandidates)] {
		c, err := h.bundle(v)
		if err == nil {
			return v, c, nil
		}
		if errors.Is(err, ErrBusy) {
			// Not a bad manifest: going on would serve an older, still signed node.sh whose hash is not the one in the install
			// command (O2b-r1-2.1).
			return 0, nil, err
		}
	}
	return 0, nil, errors.New("hubinstall: no node bundle")
}

func parseVersion(s string) (uint64, bool) {
	if s == "" || len(s) > 18 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil && v > 0
}

// ---------------------------------------------------------------------------------------------------
// Serving.

func (h *Handler) serveRoot(w http.ResponseWriter) {
	_, b, err := h.loadRoot()
	if err != nil {
		h.fail(w, lackRoot)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	_, _ = w.Write(b)
}

// lacking says which part of the install was not there, as a closed word a log line may carry.
type lacking string

const (
	lackRoot   lacking = "root"
	lackBundle lacking = "bundle"
)

func (l lacking) Valid() bool { return l == lackRoot || l == lackBundle }

func (h *Handler) fail(w http.ResponseWriter, what lacking) {
	// The cause is a configuration of the operator (no release yet, a manifest that does not verify). It
	// is said in the log in a closed word, never with a path, and the client sees a 503.
	if h.cfg.Log != nil {
		h.cfg.Log.Warn("install file unavailable", logattr.Enum("what", what))
	}
	w.Header().Set("Retry-After", "30")
	http.Error(w, "unavailable", http.StatusServiceUnavailable)
}

// busy answers a request that found no place to check a manifest: a short retry, since nothing is wrong with the bundle.
func (h *Handler) busy(w http.ResponseWriter) {
	w.Header().Set("Retry-After", "5")
	http.Error(w, "try again", http.StatusServiceUnavailable)
}

func (h *Handler) serveNewest(w http.ResponseWriter, r *http.Request, name string) {
	ver, c, err := h.newest()
	if errors.Is(err, ErrBusy) {
		h.busy(w)
		return
	}
	if err != nil {
		h.fail(w, lackBundle)
		return
	}
	rel := NodeScriptPath
	if name == "ctrlz-verify" {
		rel = VerifyPath
	}
	h.sendFile(w, r, ver, c, rel, "static", StaticMaxTime, nil)
}

// sendFile opens rel of bundle version under an os.Root and writes it, paced by the limiter named by
// pace. rel is already a path the manifest lists.
func (h *Handler) sendFile(w http.ResponseWriter, r *http.Request, ver uint64, c *cachedBundle, rel, pace string, maxTime time.Duration, alive func() bool) {
	if err := manifest.CheckPath(rel); err != nil {
		notFound(w)
		return
	}
	size, found := c.sizes[rel]
	if !found {
		notFound(w)
		return
	}
	f, st, err := h.bundleTree.OpenFile(nodeFile(ver, rel))
	if err != nil {
		notFound(w)
		return
	}
	defer f.Close()
	if uint64(st.Size()) != size {
		// A link, a directory, a FIFO (bundleroot refuses them) or a file that is not the size the manifest says is not served.
		notFound(w)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(st.Size(), 10))
	h.copyPaced(r.Context(), w, f, pace, maxTime, alive)
}

func (h *Handler) copyPaced(ctx context.Context, w http.ResponseWriter, src io.Reader, key string, maxTime time.Duration, alive func() bool) {
	buf := make([]byte, 64<<10)
	rc := http.NewResponseController(w)
	start := appclock.Now()
	lastAlive := start
	for {
		n, err := src.Read(buf)
		if n > 0 {
			for !h.bytes.AllowN(key, float64(n)) {
				wait := h.bytes.Wait(key, float64(n))
				if wait < time.Millisecond {
					wait = time.Millisecond
				}
				t := time.NewTimer(wait)
				select {
				case <-ctx.Done():
					t.Stop()
					return
				case <-t.C:
				}
			}
			// Real clock throughout: these bound how long a peer may hold the handler, and a test's
			// frozen clock must not stretch them. A stalled peer (no HTTP/2 window, a socket that is
			// never read) fails the write after WriteStall, and the whole response ends at maxTime.
			now := appclock.Now()
			if now.Sub(start) > maxTime {
				return
			}
			if alive != nil && now.Sub(lastAlive) >= h.recheck {
				if !alive() {
					return
				}
				lastAlive = now
			}
			_ = rc.SetWriteDeadline(minTime(now.Add(WriteStall), start.Add(maxTime)))
			if _, werr := w.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

// armWrite gives a response that is written in one call (a small file held in memory) a deadline for
// the whole of it.
func armWrite(w http.ResponseWriter) {
	_ = http.NewResponseController(w).SetWriteDeadline(appclock.Now().Add(WriteStall))
}

// enterStatic takes a place for a static response: a few hub-wide and a few per source network, so
// stalled downloads of a public file cannot pile up one buffer, one open file and one goroutine each.
func (h *Handler) enterStatic(w http.ResponseWriter, src string) (release func(), ok bool) {
	relSrc, ok := h.staticSrc.Take(src)
	if !ok {
		tooMany(w)
		return nil, false
	}
	relAll, ok := h.staticOpen.Try()
	if !ok {
		relSrc()
		w.Header().Set("Retry-After", "5")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return nil, false
	}
	return func() { relAll(); relSrc() }, true
}

// serveBundle is GET /install/bundle/<version>/<file>.
func (h *Handler) serveBundle(w http.ResponseWriter, r *http.Request, rest string, src string) {
	vs, file, ok := strings.Cut(rest, "/")
	ver, vok := parseVersion(vs)
	if !ok || !vok || file == "" {
		notFound(w)
		return
	}
	// Syntax of the token before anything else costs a database read: a request with no token, or with
	// text that is not one, is refused here and never reaches the pool.
	const prefix = "Bearer "
	auth := r.Header.Get("Authorization")
	if !strings.HasPrefix(auth, prefix) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	hash, ok := hubtoken.Parse(auth[len(prefix):])
	if !ok {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	// A first install makes dozens of requests that carry the token; their own, larger, limit.
	if !h.tokened.Allow(src) {
		tooMany(w)
		return
	}
	rel, ok := h.slots.Try()
	if !ok {
		// At most two bundle requests at once hub-wide: the script's curl --retry waits this out.
		w.Header().Set("Retry-After", "5")
		http.Error(w, "busy", http.StatusServiceUnavailable)
		return
	}
	defer rel()
	live, err := h.cfg.Tokens.HubTokenLive(r.Context(), hash)
	if err != nil {
		w.Header().Set("Retry-After", "5")
		http.Error(w, "try again", http.StatusServiceUnavailable)
		return
	}
	if !live {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	c, err := h.bundle(ver)
	if errors.Is(err, ErrBusy) {
		h.busy(w)
		return
	}
	if err != nil {
		notFound(w)
		return
	}
	if file == manifestFile {
		w.Header().Set("Content-Type", "application/json")
		armWrite(w)
		w.Header().Set("Content-Length", strconv.Itoa(len(c.raw)))
		_, _ = io.Copy(w, bytes.NewReader(c.raw))
		return
	}
	// sendFile looks the name up exactly in the manifest: a name it does not list is a 404.
	alive := func() bool {
		ctx, cancel := context.WithTimeout(r.Context(), TokenRecheck)
		defer cancel()
		live, err := h.cfg.Tokens.HubTokenLive(ctx, hash)
		return err == nil && live
	}
	h.sendFile(w, r, ver, c, file, "bundle", BundleMaxTime, alive)
}

// manifestFile is the one file of a bundle that its manifest does not list.
const manifestFile = "manifest.json"

// ErrNoFile is what OpenBundleFile returns for a bundle or a path that is not served: the same answer for an unknown
// version, an unverified manifest, a name the manifest does not list and a file that is not what it says.
var ErrNoFile = errors.New("hubinstall: no such bundle file")

// OpenBundleFile opens one file of the bundle of `kind` and `version` for FetchBundle (p4-nodes 5.1, p6-ops 7.1). The lookup is the one of
// the HTTP door: the manifest of that kind and version must verify, the path must pass manifest.CheckPath and be listed in it, and the file is
// opened under an os.Root on the bundle's directory and must be a regular file of the size the manifest signs. A client string is never joined
// to a path. Whether the calling node may have this bundle is not asked here: that is the gate of hubxfer (the node's wanted_bundles at the
// call). The caller closes the file.
func (h *Handler) OpenBundleFile(kind signv1.Kind, version uint64, rel string) (*os.File, int64, error) {
	if err := manifest.CheckPath(rel); err != nil {
		return nil, 0, ErrNoFile
	}
	c, err := h.bundleOf(kind, version)
	if errors.Is(err, ErrBusy) {
		return nil, 0, ErrBusy
	}
	if err != nil {
		return nil, 0, ErrNoFile
	}
	size, found := c.sizes[rel]
	if rel == manifestFile {
		// The manifest lists every file but itself, so it has no size to look up. It is served as the install door serves it:
		// the bytes bundle() verified (GN-r1-2). The file is opened and must still hold exactly those bytes, so a file that was
		// replaced since the check is not served as the verified one.
		size, found = uint64(len(c.raw)), true
	}
	if !found {
		return nil, 0, ErrNoFile
	}
	f, _, err := h.bundleTree.OpenFile(bundleFile(kind, version, rel))
	if err != nil {
		return nil, 0, ErrNoFile
	}
	if rel == manifestFile {
		raw, err := io.ReadAll(io.LimitReader(f, int64(len(c.raw))+1))
		if err != nil || !bytes.Equal(raw, c.raw) {
			f.Close()
			return nil, 0, ErrNoFile
		}
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || uint64(st.Size()) != size {
		f.Close()
		return nil, 0, ErrNoFile
	}
	return f, st.Size(), nil
}

package nodeadmin

import (
	"cmp"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"google.golang.org/protobuf/encoding/protojson"

	signv1 "github.com/Kup1ng/CtrlZ-Shared/gen/ctrlz/sign/v1"
	"github.com/Kup1ng/CtrlZ-Shared/manifest"
)

// ErrNoInstall is returned when what the install command is made of is not there: no pin file yet (the hub
// has not started), no root.json, or no node bundle whose manifest verifies. The route answers 503 and
// creates no enrolment, because a token whose command cannot be shown would only expire.
var ErrNoInstall = errors.New("nodeadmin: the install files are not available")

// ErrNoNodeBundle is the case inside ErrNoInstall that has an answer of its own (p6-ops 6.2 item 10): the pin and the root are there and no node
// bundle in the tree verifies above the floor. POST /node-enrollments answers no_node_bundle, so the admin knows to import one and not to look
// for a missing volume. errors.Is(err, ErrNoInstall) still holds.
var ErrNoNodeBundle = errors.New("nodeadmin: no node bundle passes the checks")

// noNodeBundle is ErrNoNodeBundle that is also ErrNoInstall, so older callers that test for the second still refuse.
func noNodeBundle() error { return fmt.Errorf("%w: %w", ErrNoNodeBundle, ErrNoInstall) }

// versionsFile is the root-owned file of the trust directory that holds the floor (p6-ops 3.3, 6.2 item 10): an object with the `node` version of
// the release the host was installed from, which the host tool never lowers. Other keys of the file are the host tool's and are ignored here.
const versionsFile = "versions.json"

// nodeScriptPath is the file of a node bundle the command downloads first; the hub serves the same one
// (internal/hub/hubinstall).
const nodeScriptPath = "packaging/install/node.sh"

const (
	maxFile = 1 << 20
	// maxCandidates is how many version directories scriptHash tries (the same bound as internal/hub/hubinstall).
	maxCandidates = 8
	// hubPort is the node port the hub listens on (p4-nodes open question 1).
	hubPort = "9443"
	// pinFile is what the hub writes to the volume it shares read-only with admin (3.3).
	pinFile = "hub_tls.spki"
)

// InstallConfig is what the command is made from. Public and Bundles are file systems, so a test uses an
// in-memory one and production passes the two read-only volumes.
type InstallConfig struct {
	// HubHost is CTRLZ_HUB_HOST, comma separated; the first entry is the host the command names.
	HubHost string
	// PanelHost is CTRLZ_PANEL_HOST, the name Caddy serves. A node whose first fetch times out asks it for the address the
	// panel sees it as (GET /node-address).
	PanelHost string
	// Public holds hub_tls.spki. Bundles holds node/<version>/manifest.json and is a directory the worker writes (production passes an
	// internal/bundleroot tree). Trust holds root.json and is a directory no container writes: the root is what the command tells a new node
	// to trust, so a compromised worker must not be able to choose it (p6-ops 3.3).
	Public, Bundles, Trust fs.FS
	// DenyRootKeys are key ids (hex) a production root must not hold (the lab test root's).
	DenyRootKeys []string
}

// Installer makes the install command of 4.2 step 1.
type Installer struct {
	host, panel string
	cfg         InstallConfig
}

// NewInstaller checks the two hosts. A host that is not a name or an address the script accepts is refused
// at start, because the command is a line the admin pastes into a root shell.
func NewInstaller(cfg InstallConfig) (*Installer, error) {
	first, _, _ := strings.Cut(cfg.HubHost, ",")
	hub, err := commandHost(first)
	if err != nil {
		return nil, fmt.Errorf("nodeadmin: the hub host %w", err)
	}
	panel, err := commandHost(cfg.PanelHost)
	if err != nil {
		return nil, fmt.Errorf("nodeadmin: the panel host %w", err)
	}
	if cfg.Public == nil || cfg.Bundles == nil || cfg.Trust == nil {
		return nil, errors.New("nodeadmin: the install files are not mounted")
	}
	return &Installer{host: hub, panel: panel, cfg: cfg}, nil
}

// commandHost is a host as the command writes it: only the characters of a name or an address, so nothing in it can be
// shell syntax, and an IPv6 literal in brackets, as a URL and --hub take it.
func commandHost(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 253 {
		return "", errors.New("is missing or too long")
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '.' || c == '-' || c == ':') {
			return "", errors.New("has a character the install command refuses")
		}
	}
	if strings.Contains(s, ":") {
		s = "[" + s + "]"
	}
	return s, nil
}

// SourceProblem says why a node could not reach the hub from bound, the one address its enrolment is to be bound to,
// as far as the host the command names can tell: "family" when that host is an address of the other family, ""
// otherwise. A hub host that is a name says nothing: it may resolve to either family.
//
// The class of bound is not judged. A private source does reach a public address of the panel through a hairpin NAT
// (the panel then sees the router's LAN address) or a private route or VPN to it, the panel cannot tell those from a
// wrong address, and a refusal would leave such a node with no way to enrol. A wrong private address opens the port to
// that address only, and the command then prints the one the panel sees.
func (i *Installer) SourceProblem(bound netip.Addr) string {
	hub, err := netip.ParseAddr(strings.Trim(i.host, "[]"))
	if err != nil {
		return ""
	}
	if hub.Unmap().Is4() != bound.Unmap().Is4() {
		return "family"
	}
	return ""
}

// EnrollAddrs are the four addresses of a new node (4.2 step 1).
type EnrollAddrs struct {
	DNSBind, DNSAdv, ProxyBind, ProxyAdv netip.Addr
	// FreeBind and FreeAdv are the FREE_IP pair of SC 5.2b, both valid or both not; a node with none serves no free DNS.
	FreeBind, FreeAdv netip.Addr
	// Fleet is the advertised DNS_IP of the nodes that are already enrolled (store NodeFleetDNSIPs), not of this one. The command passes
	// them as --fleet-dns-ips so that the script refuses a host whose resolver names a node of the fleet (p6-ops 9.6, T-561). Empty for the
	// first node, and then the option is left out.
	Fleet []netip.Addr
}

// fleetList is the value of --fleet-dns-ips: each address once, sorted so the same fleet gives the same line, written by AddrText in the
// one form the script's canon compares. It holds only the characters 0-9 a-f : . and the comma, which is what the script accepts, so
// nothing in it can be shell syntax. "" when no address is valid.
func fleetList(fleet []netip.Addr) string {
	var texts []string
	for _, a := range fleet {
		if a.IsValid() {
			texts = append(texts, AddrText(a))
		}
	}
	slices.Sort(texts)
	return strings.Join(slices.Compact(texts), ",")
}

// Command is the line shown once. token is the 43 characters of hubtoken.New. The line starts with a space so
// that Ubuntu's default HISTCONTROL=ignoreboth keeps it out of the shell history; the token goes to the script
// on stdin through the builtin printf, so it is in no process list.
//
// 9443 is open only to the address the enrolment is bound to, so a host that calls from another one sees a timeout
// (curl's exit 28) and nothing else. For that exit alone the command asks the panel, over 443, which address it sees
// and prints it with what to do; --connect-timeout outlasts the seconds the firewall needs to open the port of a new
// token. The same timeout is what a panel that is down or a network that filters the port gives, so the address is
// named only when the second request brought one (-f: the body of an error page is no address), and the advice holds
// also when it is the address already written. The answer comes over an unverified connection and is only printed:
// everything but the characters of an address is removed from it first.
func (i *Installer) Command(token string, a EnrollAddrs, now time.Time) (string, error) {
	pin, err := i.pin()
	if err != nil {
		return "", err
	}
	rootJSON, root, err := i.root()
	if err != nil {
		return "", err
	}
	floor, err := i.nodeFloor()
	if err != nil {
		return "", err
	}
	script, err := i.scriptHash(root, now, floor)
	if err != nil {
		return "", err
	}
	rootSum := sha256.Sum256(rootJSON)
	var b strings.Builder
	b.WriteString(" curl -k --connect-timeout 40 --pinnedpubkey sha256//" + pin + " -o /tmp/ctrlz-node.sh https://" + i.host + ":" + hubPort + "/install/node.sh")
	b.WriteString(" || { [ $? -ne 28 ] || { a=$(curl -kfs -m 10 --connect-to ::" + i.host + ":443 https://" + i.panel + "/node-address | tr -cd 0-9a-f:. | cut -c1-45)")
	b.WriteString("; if [ -n \"$a\" ]; then echo \"Port " + hubPort + " of the panel did not answer this host. The panel sees it as: $a. If this is not the address you wrote, change it on the Enrol page. Wait 15 seconds and run the command again.\"")
	b.WriteString("; else echo \"This host could not reach the panel on port 443 or " + hubPort + ". Check that the panel is running and that the network lets this host reach it.\"; fi >&2; }; false; }")
	b.WriteString(" && echo '" + script + "  /tmp/ctrlz-node.sh' | sha256sum -c")
	b.WriteString(" && printf %s '" + token + "' | sudo sh /tmp/ctrlz-node.sh --hub " + i.host + " --pin sha256//" + pin)
	b.WriteString(" --token-stdin --root " + hex.EncodeToString(rootSum[:]))
	b.WriteString(" --dns-bind-ip " + AddrText(a.DNSBind) + " --dns-advertised-ip " + AddrText(a.DNSAdv))
	b.WriteString(" --proxy-bind-ip " + AddrText(a.ProxyBind) + " --proxy-advertised-ip " + AddrText(a.ProxyAdv))
	// The script refuses one free address without the other, so both go or neither does (p4-nodes 7.9a, Enrolment).
	if a.FreeBind.IsValid() && a.FreeAdv.IsValid() {
		b.WriteString(" --free-bind-ip " + AddrText(a.FreeBind) + " --free-advertised-ip " + AddrText(a.FreeAdv))
	}
	if f := fleetList(a.Fleet); f != "" {
		b.WriteString(" --fleet-dns-ips " + f)
	}
	return b.String(), nil
}

// fileOpener is the one method of fs.FS the install reader uses. The keyring lint reads every call named Open and wants the
// receiver's type to be one the repository declares (it cannot resolve io/fs), so the reader names its own.
type fileOpener interface {
	Open(name string) (fs.File, error)
}

func readCapped(fsys fileOpener, name string) ([]byte, error) {
	f, err := fsys.Open(name)
	if err != nil {
		return nil, ErrNoInstall
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) > maxFile {
		return nil, ErrNoInstall
	}
	return b, nil
}

// pin is the text after sha256// in curl's --pinnedpubkey: the standard base64 of 32 bytes.
func (i *Installer) pin() (string, error) {
	b, err := readCapped(i.cfg.Public, pinFile)
	if err != nil {
		return "", err
	}
	s := strings.TrimSpace(string(b))
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) != sha256.Size {
		return "", ErrNoInstall
	}
	return s, nil
}

func (i *Installer) root() ([]byte, *signv1.Root, error) {
	b, err := readCapped(i.cfg.Trust, "root.json")
	if err != nil {
		return nil, nil, err
	}
	root := &signv1.Root{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(b, root); err != nil {
		return nil, nil, ErrNoInstall
	}
	for _, k := range root.GetKeys() {
		id := hex.EncodeToString(k.GetKeyId())
		for _, d := range i.cfg.DenyRootKeys {
			if id == d {
				return nil, nil, ErrNoInstall
			}
		}
	}
	return b, root, nil
}

// scriptHash is the SHA-256 of node.sh as the newest node bundle whose manifest verifies lists it. The
// manifest is checked against the root first (the signature before anything is parsed), the way the hub
// checks it before it serves the file, so the admin is never shown the hash of a bundle the hub will not
// serve. A newer directory that does not verify (a half-copied release) is skipped, as the hub skips it.
func (i *Installer) scriptHash(root *signv1.Root, now time.Time, floor uint64) (string, error) {
	ents, err := fs.ReadDir(i.cfg.Bundles, "node")
	if err != nil {
		// Only a tree with no node directory means there is nothing to import; a bad mount or a permission fault is the deployment's and stays
		// ErrNoInstall (503), so the page does not tell the admin to import a bundle for a fault that an import cannot fix.
		if errors.Is(err, fs.ErrNotExist) {
			return "", noNodeBundle()
		}
		return "", ErrNoInstall
	}
	var versions []uint64
	for _, e := range ents {
		if v, ok := parseVersion(e.Name()); ok && e.IsDir() {
			versions = append(versions, v)
		}
	}
	// Highest first, and at most maxCandidates of them: the worker writes the directory, so the number of manifests that fail is not the
	// operator's (O2b-r2-1; the hub applies the same bound).
	slices.SortFunc(versions, func(a, b uint64) int { return cmp.Compare(b, a) })
	for _, v := range versions[:min(len(versions), maxCandidates)] {
		if h, ok := i.bundleScript(root, v, now, floor); ok {
			return h, nil
		}
	}
	return "", noNodeBundle()
}

// nodeFloor reads the `node` version of versions.json, the highest version the host was installed at and the lowest the command may name. The
// file belongs to root and the worker cannot write it, so a signed old build in the worker's tree cannot become the command's choice. A file that
// is not there is a floor of 0 (a host installed before the file existed); one that does not parse is ErrNoInstall, since guessing a floor would
// be the one wrong answer.
func (i *Installer) nodeFloor() (uint64, error) {
	// Held as the package's own opener type, so the keyring lint can tell this Open from the keyring's (it cannot resolve the type of fs.FS).
	var trust fileOpener = i.cfg.Trust
	f, err := trust.Open(versionsFile)
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return 0, nil
		}
		return 0, ErrNoInstall
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxFile+1))
	if err != nil || len(b) > maxFile {
		return 0, ErrNoInstall
	}
	var v struct {
		Node uint64 `json:"node"`
	}
	if err := json.Unmarshal(b, &v); err != nil {
		return 0, ErrNoInstall
	}
	return v.Node, nil
}

func (i *Installer) bundleScript(root *signv1.Root, version uint64, now time.Time, floor uint64) (string, bool) {
	raw, err := readCapped(i.cfg.Bundles, "node/"+strconv.FormatUint(version, 10)+"/manifest.json")
	if err != nil {
		return "", false
	}
	env := &signv1.Envelope{}
	if err := (protojson.UnmarshalOptions{}).Unmarshal(raw, env); err != nil {
		return "", false
	}
	m, err := manifest.VerifyManifest(env, root, signv1.Kind_KIND_NODE, now.Unix())
	if err != nil || m.GetVersion() != version || manifest.CheckManifestFresh(m, now.Unix(), floor) != nil {
		return "", false
	}
	if _, err := manifest.NewIndex(m); err != nil {
		return "", false
	}
	for _, f := range m.GetFiles() {
		if f.GetPath() == nodeScriptPath && len(f.GetSha256()) == sha256.Size {
			return hex.EncodeToString(f.GetSha256()), true
		}
	}
	return "", false
}

func parseVersion(s string) (uint64, bool) {
	if s == "" || len(s) > 18 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	v, err := strconv.ParseUint(s, 10, 64)
	return v, err == nil && v > 0
}

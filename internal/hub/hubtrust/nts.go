package hubtrust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubalert"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubpki"
	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// The NTS leaf of the panel host's chrony (p4-nodes 7.10, T-087). Nodes take their time from the panel over NTS and trust only
// the node CA for it (nosystemcert), so chrony's NTS-KE server needs a certificate that CA signed, for the name the nodes dial.
// The hub is the one process that holds the CA key, so it writes the leaf into the directory the host's chrony reads
// (/etc/chrony/ctrlz-nts on the panel host, bind-mounted into the hub; p6-ops 3.3) when it is missing or a third of its life is left.
//
// chrony reads the files only at start, so writing them is not enough: the operator restarts chrony, and the hub says so with an
// alert. The key is a fresh one made for this leaf and kept in no table: the file is its only copy, and a lost file is a new
// leaf and one more restart.

// NTS file names, read by deploy/chrony/panel.conf (ntsservercert, ntsserverkey).
const (
	NTSCertFile = "nts.crt"
	NTSKeyFile  = "nts.key"

	// ntsFileMode is the mode of every file of the directory (p6-ops 9.4), which `ctrlz doctor` checks: the hub's to write, chrony's to read
	// through the directory's group, and nobody else's. The certificate is no secret, but one mode for the directory is one thing to check.
	ntsFileMode os.FileMode = 0o640

	// ntsOwedFile marks an alert that is owed: it is written before the leaf and removed once the alert is in the database,
	// so a database that fails at that moment, or a hub that restarts, still gets the operator told to restart chrony.
	ntsOwedFile = ".nts-restart-owed"

	// NTSStartedFile is touched by the host each time chrony starts (deploy/chrony/ctrlz-nts-started.conf, a systemd drop-in with
	// ExecStartPost) in the read-only directory MarkDir. chrony reads the leaf only at start, so a start newer than the leaf is the fact that it serves it. The hub cannot ask
	// chrony itself: the host firewall refuses its container TCP 4460 on purpose (P6 9.5), and the hub sees no host process.
	NTSStartedFile = ".chrony-started"

	// ntsAlertKey is the key of the one NTS alert: its subject is the panel host, not a node.
	ntsAlertKey = "panel"
)

// NTS keeps the files current.
type NTS struct {
	CA  *hubpki.NodeCA
	Dir string
	// MarkDir holds the host's chrony start mark, a directory the hub reads and cannot write (mounted read-only: ExecStartPost runs as root only through the "!" prefix, which drops just User=, Group= and
	// SupplementaryGroups= because the packaged unit's User= is _chrony; the unit's capability bounding set and sandbox still apply;
	// so no directory the hub writes may hold the mark, HA-r1-3). Empty reads no mark and the alert is closed by hand.
	MarkDir string
	Hosts   string // CTRLZ_HUB_HOST: the names the nodes dial, which are the leaf's SANs
	Now     func() time.Time
	Alerts  Alerter
	Log     *slog.Logger // may be nil; it carries the one warning that a renewed key lost its group

	chgrp func(path string, uid, gid int) error // os.Chown unless a test says otherwise

	open *hubalert.Open // the end of the alert, made at first use; Ensure runs in one goroutine
}

// Ensure writes a leaf when the directory has none that is usable, and says whether it did. A usable leaf is one the current
// node CA signed, for the wanted names, matched by the key file beside it, with more than a third of its life left. An alert
// asks the operator to restart chrony after every write (the first one included, because chrony cannot have started on files
// that did not exist); a failed write returns the error and raises none. An alert that could not be stored is owed, and the next
// pass raises it before anything else, so the one signal the operator is given is never lost with a failed insert.
func (n *NTS) Ensure(ctx context.Context) (bool, error) {
	wrote, err := n.ensure(ctx)
	n.chronyStarted()
	return wrote, err
}

func (n *NTS) ensure(ctx context.Context) (bool, error) {
	dns, ips, err := hubpki.Names(n.Hosts)
	if err != nil {
		return false, fmt.Errorf("hubtrust: the NTS names: %w", err)
	}
	now := n.Now()
	if n.usable(dns, ips, now) {
		n.tighten()
		return false, n.settle(ctx)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return false, err
	}
	iss, err := n.CA.IssueServer(&key.PublicKey, "ctrlz-ntp", dns, ips, hubpki.NTSLife, now)
	if err != nil {
		return false, err
	}
	kder, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return false, err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder})
	// The leaf and the node CA, so a client that holds only a part of the chain still verifies it.
	chain := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: iss.DER}), n.CA.PEM()...)
	// The key goes first: a reader that finds the new certificate always finds its key, and a crash between the two leaves the
	// old certificate over a new key, which usable() sees as a mismatch and replaces on the next pass.
	// The debt is recorded first: if this is the file that cannot be written nothing else was, and no alert is wanted.
	// A marker an earlier pass left is a debt for a leaf that is already on disk (its alert insert failed); this call may remove
	// only a marker it made itself, or a disk error here would erase that debt and nobody would be told to restart chrony (GP-r1-3).
	owed := filepath.Join(n.Dir, ntsOwedFile)
	_, statErr := os.Stat(owed)
	hadDebt := statErr == nil
	if err := os.WriteFile(owed, nil, ntsFileMode); err != nil {
		return false, err
	}
	keptGroup, err := writeAtomic(n.chown(), filepath.Join(n.Dir, NTSKeyFile), keyPEM, ntsFileMode)
	if err != nil {
		if !hadDebt {
			_ = os.Remove(owed)
		}
		return false, err
	}
	if !keptGroup && n.Log != nil {
		// Said at the write, before the restart the operator is asked for: afterwards chrony may not read the key and NTS-KE
		// is down for every node. No path, no key, no group id in the text.
		n.Log.Warn("the renewed NTS key could not keep the group of the old one; the NTS directory must be setgid with the group chrony reads by, mode 2750 (deploy/chrony/panel.conf), or chrony may not read the key after its restart")
	}
	if _, err := writeAtomic(n.chown(), filepath.Join(n.Dir, NTSCertFile), chain, ntsFileMode); err != nil {
		// The key is new and the certificate old: usable() sees the mismatch, the next pass writes both again, and the debt
		// stays until that pass pays it.
		return false, err
	}
	return true, n.settle(ctx)
}

// tighten gives a leaf that stays its mode. A hub before 2026-12-25 wrote the certificate 0644, and a leaf lives for years, so without this
// such a host would fail its doctor until the renewal. The alert's marks compare modification times, which a chmod leaves alone.
func (n *NTS) tighten() {
	for _, name := range []string{NTSCertFile, NTSKeyFile} {
		p := filepath.Join(n.Dir, name)
		if fi, err := os.Lstat(p); err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm() == ntsFileMode {
			continue
		}
		if err := os.Chmod(p, ntsFileMode); err != nil && n.Log != nil {
			n.Log.Warn("the mode of a file of the NTS leaf could not be set to 0640")
		}
	}
}

// settle pays an owed alert and clears the debt. A failure leaves the debt for the next pass; the leaf itself is already
// written, so the caller learns the alert failed and not that the leaf did.
func (n *NTS) settle(ctx context.Context) error {
	owed := filepath.Join(n.Dir, ntsOwedFile)
	if _, err := os.Stat(owed); err != nil {
		return nil
	}
	if n.Alerts != nil {
		// Names only: the alert carries no key, path or serial.
		if err := n.Alerts.HubAlert(ctx, "warning", store.HubAlertNTSLeafWritten, map[string]string{"key": ntsAlertKey, "action": "restart_chrony"}); err != nil {
			return fmt.Errorf("hubtrust: the NTS alert: %w", err)
		}
		n.openAlert().Bad(ntsAlertKey)
	}
	return os.Remove(owed)
}

func (n *NTS) openAlert() *hubalert.Open {
	if n.open == nil {
		n.open = hubalert.NewOpen(store.HubAlertNTSLeafWritten, hubalert.Direct(n.Alerts), n.Now)
	}
	return n.open
}

// chronyStarted ends the alert when the host's marker of a chrony start is newer than the leaf. With no marker (no drop-in installed)
// it does nothing, and the alert stays until the operator closes it: the hub never guesses that chrony restarted. A debt (an alert
// not yet stored) is left alone, so the alert that is owed is raised before anything ends it.
func (n *NTS) chronyStarted() {
	if _, err := os.Stat(filepath.Join(n.Dir, ntsOwedFile)); err == nil {
		return
	}
	// A mark is read only from MarkDir, which the hub cannot write, and only as a regular file (Lstat): a link there is no mark. With no
	// MarkDir nothing is read; a relative name would be the working directory's.
	if n.MarkDir == "" {
		return
	}
	mark, err := os.Lstat(filepath.Join(n.MarkDir, NTSStartedFile))
	if err != nil || !mark.Mode().IsRegular() {
		return
	}
	cert, err := os.Stat(filepath.Join(n.Dir, NTSCertFile))
	if err != nil || !mark.ModTime().After(cert.ModTime()) {
		return
	}
	n.openAlert().Good(ntsAlertKey)
}

// usable reads the two files back and judges them. Anything unreadable is not usable: the answer to every doubt is a new leaf.
func (n *NTS) usable(dns []string, ips []net.IP, now time.Time) bool {
	certPEM, err := os.ReadFile(filepath.Join(n.Dir, NTSCertFile))
	if err != nil {
		return false
	}
	keyPEM, err := os.ReadFile(filepath.Join(n.Dir, NTSKeyFile))
	if err != nil {
		return false
	}
	blk, _ := pem.Decode(certPEM)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return false
	}
	leaf, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return false
	}
	kblk, _ := pem.Decode(keyPEM)
	if kblk == nil {
		return false
	}
	k, err := x509.ParsePKCS8PrivateKey(kblk.Bytes)
	if err != nil {
		return false
	}
	ek, ok := k.(*ecdsa.PrivateKey)
	if !ok || !ek.PublicKey.Equal(leaf.PublicKey) {
		return false
	}
	// Signed by the CA in force now: a node CA that was replaced orphans every leaf of the old one.
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: n.CA.Pool(), CurrentTime: now, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return false
	}
	// The names the nodes dial are the names the leaf has: a changed CTRLZ_HUB_HOST needs a new leaf.
	have := slices.Clone(leaf.DNSNames)
	want := slices.Clone(dns)
	slices.Sort(have)
	slices.Sort(want)
	if !slices.Equal(have, want) || len(leaf.IPAddresses) != len(ips) {
		return false
	}
	for _, ip := range ips {
		if !slices.ContainsFunc(leaf.IPAddresses, ip.Equal) {
			return false
		}
	}
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	return leaf.NotAfter.Sub(now) > life/3
}

// writeAtomic writes a file through a temporary file and a rename, so chrony never reads half of one.
// keptGroup is false when the group of the file it replaces could not be handed on.
func writeAtomic(chown func(string, int, int) error, path string, data []byte, mode os.FileMode) (keptGroup bool, err error) {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".nts-*")
	if err != nil {
		return true, err
	}
	name := tmp.Name()
	_, werr := tmp.Write(data)
	cerr := tmp.Close()
	// A file renamed over another is a new inode, and the operator's grant for chrony (a group) sat on the old
	// one. Keep the group where the process may; what survives for certain is the setgid bit of the directory, which gives every new file its
	// group (deploy/chrony/panel.conf says so).
	keptGroup = keepGroup(chown, path, name)
	if err := errors.Join(werr, cerr, os.Chmod(name, mode)); err != nil {
		_ = os.Remove(name)
		return keptGroup, err
	}
	if err := os.Rename(name, path); err != nil {
		_ = os.Remove(name)
		return keptGroup, err
	}
	return keptGroup, nil
}

func (n *NTS) chown() func(string, int, int) error {
	if n.chgrp != nil {
		return n.chgrp
	}
	return os.Chown
}

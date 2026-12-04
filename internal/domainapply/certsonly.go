package domainapply

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"github.com/Kup1ng/CtrlZ-Panel/internal/store"
)

// `domain-apply --certs-only` and its two companions (p6-ops 5.6). The daily timer runs them for hosts that are already applied,
// so a renewed panel or admin certificate reaches Caddy with no step of the owner. The three calls are the one-shot's half of
// scripts/domain-apply.sh --certs-only, which holds the lock, validates the Caddyfile, restarts Caddy and waits for it:
//
//	--certs-only     the first run: pick with the one rule of 4.3, write each changed file by rename, keep the snippet it
//	                 replaced as <host>.caddy.prev, and say on the standard output whether anything changed
//	--certs-commit   after Caddy serves the files: set applied_panel_cert_id and applied_admin_cert_id, and drop the .prev files
//	--certs-restore  after a failure: put the .prev files back
//
// A domain change is not here. The hosts must be what the .env already holds, and the .env is never touched: a host that
// changed, or that was never applied, is a step of the owner with domain-apply.sh and no timer.

// ErrNotApplied is CertsOnly's answer when the plan's hosts are not the ones the .env holds: no full apply has run for them, or
// the owner has a domain change pending. The script ends without a change (exit code exitNotApplied).
var ErrNotApplied = errors.New("the hosts are not applied yet (or a domain change is pending): run domain-apply.sh, not the timer")

// exitNotApplied is the exit code of ErrNotApplied; the script reads it. Keep the two in step.
const exitNotApplied = 4

const prevSuffix = ".prev"

// hostsApplied says the .env holds the three hosts the plan made.
func hostsApplied(p *plan) bool {
	for _, kv := range p.pairs[:3] { // panel, admin, claim: the three before CTRLZ_VERIFY_ORIGIN
		if envValue(p.envText, kv.key) != kv.value {
			return false
		}
	}
	return true
}

// CertsOnly is the first run. changed is true when a file was written or removed, and also while a .prev file of an earlier
// run is still there: that run was cut off before Caddy was known to serve what it wrote, so Caddy must be restarted and the
// ids recorded, whatever the files say now.
func CertsOnly(ctx context.Context, in Inputs) (changed bool, err error) {
	p, err := makePlan(ctx, in)
	if err != nil {
		return false, err
	}
	defer p.wipe()
	if !hostsApplied(p) {
		return false, ErrNotApplied
	}
	if err := os.MkdirAll(in.TLSDir, 0o700); err != nil {
		return false, fmt.Errorf("make the certificate directory: %w", err)
	}
	for _, t := range p.targets {
		if t.inst == nil {
			continue
		}
		crt, key := pairNames(t.kind, t.inst.id)
		for _, f := range []struct {
			name string
			data []byte
			what string
		}{{crt, t.inst.chain, "certificate"}, {key, t.inst.key, "key"}} {
			if same(in.TLSDir, f.name, f.data) {
				continue
			}
			if err := writeAtomic(in.TLSDir, f.name, f.data, 0o600); err != nil {
				return changed, fmt.Errorf("write the %s of the %s host: %w", f.what, t.what(), err)
			}
			changed = true
		}
	}
	// The snippets last, each after keeping the one it replaces: a stop between two renames leaves old or new snippets that
	// each name a complete pair, and --certs-restore knows what to put back.
	for _, t := range p.targets {
		moved, err := t.moveSnippet(in.TLSDir)
		if err != nil {
			return changed, err
		}
		changed = changed || moved
	}
	left, err := prevFiles(in.TLSDir, []string{p.panelHost, p.adminHost, p.claimHost})
	if err != nil {
		return changed, err
	}
	return changed || len(left) > 0, nil
}

// moveSnippet puts the snippet of the target in place by the rules of writeFiles, keeping the one it replaces. It reports whether
// the snippet changed. A .prev that is already there is never overwritten: it is the state before the run that was cut off.
func (t *target) moveSnippet(dir string) (bool, error) {
	path := snippetPath(dir, t.host)
	cur, exists, err := readSnippet(dir, t.host)
	if err != nil {
		return false, fmt.Errorf("read the snippet of the %s host: %w", t.what(), err)
	}
	var want []byte
	if t.inst != nil {
		want = []byte(snippetText(t.kind, t.inst.id))
	} else {
		// No certificate passes the rule: the host runs on the private CA, unless the host script's own pair serves it (acme.go).
		if ok, aerr := acmeInstalled(dir, t.host); aerr != nil {
			return false, fmt.Errorf("check the snippet of the %s host: %w", t.what(), aerr)
		} else if ok || !exists {
			return false, nil
		}
	}
	if exists && bytes.Equal(cur, want) {
		return false, nil
	}
	prev := path + prevSuffix
	if _, perr := os.Lstat(prev); errors.Is(perr, os.ErrNotExist) {
		// An empty .prev says the snippet did not exist before: a snippet is never empty.
		if err := writeAtomic(dir, snippetName(t.host)+prevSuffix, cur, 0o600); err != nil {
			return false, fmt.Errorf("keep the snippet of the %s host: %w", t.what(), err)
		}
	} else if perr != nil {
		return false, fmt.Errorf("look for the kept snippet of the %s host: %w", t.what(), perr)
	}
	if t.inst == nil {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return false, fmt.Errorf("remove the snippet of the %s host: %w", t.what(), err)
		}
		return true, nil
	}
	if err := writeAtomic(dir, snippetName(t.host), want, 0o600); err != nil {
		return false, fmt.Errorf("write the snippet of the %s host: %w", t.what(), err)
	}
	return true, nil
}

// maxSnippet is the size above which a file in the snippet's place is not a snippet of ours: ours are a few hundred bytes.
const maxSnippet = 16 << 10

// readSnippet returns the bytes of the snippet of the host, copied only when it is a small regular file. Caddy runs with
// the same user as this tool and writes in this directory, so what stands at the snippet's name is not trusted: a symlink
// there to a secret that only the one-shot can read (its database password, its intake key) would be copied back into the
// Caddy volume as the .prev file. Anything that is not a regular file, or is too large, or is replaced by a symlink while
// it is read, is foreign: it is reported as existing with no content, so the .prev holds nothing of it and the snippet
// is replaced as one that was never ours.
func readSnippet(dir, host string) (data []byte, exists bool, err error) {
	name := snippetName(host)
	fi, err := os.Lstat(filepath.Join(dir, name))
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if !fi.Mode().IsRegular() || fi.Size() > maxSnippet {
		return nil, true, nil
	}
	// os.Root refuses a name that leaves the directory, so a swap to a symlink after the Lstat reads nothing outside it.
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, false, err
	}
	defer root.Close()
	f, err := root.Open(name)
	if err != nil {
		return nil, true, nil
	}
	defer f.Close()
	if st, serr := f.Stat(); serr != nil || !st.Mode().IsRegular() {
		return nil, true, nil
	}
	b, err := io.ReadAll(io.LimitReader(f, maxSnippet+1))
	if err != nil || len(b) > maxSnippet {
		return nil, true, nil
	}
	return b, true, nil
}

// same says the file holds exactly data.
func same(dir, name string, data []byte) bool {
	b, err := os.ReadFile(filepath.Join(dir, name))
	return err == nil && bytes.Equal(b, data)
}

// prevFiles lists the .prev files of the hosts.
func prevFiles(dir string, hosts []string) ([]string, error) {
	var out []string
	for _, h := range hosts {
		p := snippetPath(dir, h) + prevSuffix
		if _, err := os.Lstat(p); err == nil {
			out = append(out, p)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("look for the kept snippet of the host %s: %w", h, err)
		}
	}
	return out, nil
}

// CertsCommit is the second run, after Caddy serves the files: the same plan must still hold (the snippets are the planned ones),
// then the two certificate columns are set, then the .prev files go. A failure of the UPDATE leaves the .prev files, so the next
// run reports a change again and restarts Caddy before it records anything (CertsOnly).
func CertsCommit(ctx context.Context, in Inputs) error {
	p, err := makePlan(ctx, in)
	if err != nil {
		return err
	}
	defer p.wipe()
	if !hostsApplied(p) {
		return ErrNotApplied
	}
	for _, t := range p.targets {
		if err := checkSnippet(in.TLSDir, t); err != nil {
			return err
		}
	}
	c := store.DomainApplyCertsCommitIn{Seen: p.settings}
	if p.targets[0].inst != nil {
		c.PanelCert = &p.targets[0].inst.id
	}
	if p.targets[1].inst != nil {
		c.AdminCert = &p.targets[1].inst.id
	}
	if err := in.Source.DomainApplyCommitCerts(ctx, c); err != nil {
		return fmt.Errorf("record the applied certificates: %w", err)
	}
	for _, t := range p.targets {
		if t.inst != nil {
			fmt.Fprintf(in.Log, "%s host %s: certificate %s\n", t.what(), t.host, t.inst.id)
		}
	}
	left, err := prevFiles(in.TLSDir, []string{p.panelHost, p.adminHost, p.claimHost})
	if err != nil {
		return err
	}
	for _, f := range left {
		if err := os.Remove(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove a kept snippet: %w", err)
		}
	}
	return nil
}

// CertsRestore puts the .prev files back: after a failure the script restarts Caddy on them. It needs the .env and the directory
// and no database login or key. The pair a failed run wrote stays, and so does every other file: nothing names it, and the next
// --prune removes it. A snippet whose .prev is empty did not exist before and is removed.
func CertsRestore(in Inputs) error {
	envText, err := os.ReadFile(in.EnvFile)
	if err != nil {
		return fmt.Errorf("read the .env file: %w", err)
	}
	var errs []error
	for _, h := range servedHosts(envText) {
		prev := snippetPath(in.TLSDir, h) + prevSuffix
		fi, err := os.Lstat(prev)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil || !fi.Mode().IsRegular() {
			errs = append(errs, fmt.Errorf("the kept snippet of the host %s cannot be used", h))
			continue
		}
		if fi.Size() == 0 {
			if err := os.Remove(snippetPath(in.TLSDir, h)); err != nil && !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, fmt.Errorf("remove the snippet of the host %s: %w", h, err))
				continue
			}
			_ = os.Remove(prev)
			continue
		}
		if err := os.Rename(prev, snippetPath(in.TLSDir, h)); err != nil {
			errs = append(errs, fmt.Errorf("put the snippet of the host %s back: %w", h, err))
		}
	}
	syncDir(in.TLSDir)
	return errors.Join(errs...)
}

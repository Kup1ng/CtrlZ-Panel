package restore

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops"
	"github.com/Kup1ng/CtrlZ-Panel/internal/hostops/catalog"
)

// The two things a restore does after its services are known to be needed: the `system.restore` row of the audit chain (before the services
// start) and the rotation of the Endpoints that came back with an identity nobody holds (after they run). Both go through verbs of
// host-compose.sh, because the admin and the api containers are the ones that hold the keys and the writer of the chain.

var _ RestoreNoter = (*RealHost)(nil)
var _ EndpointRotator = (*RealHost)(nil)

// uuidText is the canonical form the audit note and the rotation accept; anything else never reaches a command line.
var uuidText = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// maxRotateArgs keeps one call of rotate-endpoint below what the command accepts (admincli maxRotate).
const maxRotateArgs = 200

// NoteRestore writes `system.restore` through a one-off admin container (the running one was stopped in step 2). The values are those of the
// `restore` line of the catalog, which step 10 signed a moment ago; the flags carry their reasons, and the host passes them as the closed
// words the command will check again.
func (h *RealHost) NoteRestore(ctx context.Context, st State) error {
	args := []string{h.hostCompose(), "admin-oneoff", "audit-note", "system.restore"}
	if st.To != "" {
		args = append(args, "--to", st.To)
	}
	for _, f := range st.Flags {
		name, reason, _ := strings.Cut(f, ":")
		switch name {
		case "stale-facts", "closing-only", "undelete":
			args = append(args, "--"+name, reason)
		case "clickhouse":
			args = append(args, "--clickhouse", "yes")
		case "skip-clickhouse":
			args = append(args, "--skip-clickhouse", "yes")
		case "secrets":
			args = append(args, "--secrets", "yes")
		}
	}
	if st.KeyLines > 0 {
		args = append(args, "--key-lines", strconv.Itoa(st.KeyLines))
	}
	stopped, err := time.Parse(catalog.TimeLayout, st.StoppedAt)
	if err != nil {
		return errors.New("restore.json holds no time of the stop")
	}
	promoted, err := time.Parse(catalog.TimeLayout, st.PromotedAt)
	if err != nil {
		return errors.New("restore.json holds no time of the promotion")
	}
	args = append(args,
		"--timeline", strconv.Itoa(st.NewTimeline), "--parent", strconv.Itoa(st.Timeline), "--fork-lsn", st.ForkLSN,
		"--stopped-at", strconv.FormatInt(stopped.Unix(), 10), "--promoted-at", strconv.FormatInt(promoted.Unix(), 10),
		"--head-id", strconv.FormatInt(st.HeadID, 10), "--cut-head-id", strconv.FormatInt(st.CutHeadID, 10))
	if st.CutHeadHash != "" {
		args = append(args, "--cut-head", st.CutHeadHash)
	}
	if _, err := h.Run.Run(ctx, "sh", args...); err != nil {
		return fmt.Errorf("audit-note failed (%d)", hostops.ExitCode(err))
	}
	return nil
}

// RotateEndpoints runs `ctrlz rotate-endpoint TENANT ID...` in the api container for each tenant of the list ("TENANT ID" entries) and
// answers the entries that were not rotated, so a killed or failed run is repeated with what is left. save is called after every chunk with
// the entries still to do, in the order they came, and the caller writes them to its record: the services run during the rotation, a tenant
// that is already given its identity sets its devices up, and a repeat that rotated it again would end that identity (C1-r1-3). A failing save
// stops the run, since going on would rotate more than the record knows. An Endpoint that is gone (the tenant
// deleted it in the meantime) is "missing" and is dropped: there is nothing to rotate. The output is read for its closed words only.
func (h *RealHost) RotateEndpoints(ctx context.Context, items []string, save func(left []string) error) ([]string, error) {
	byTenant := map[string][]string{}
	var tenants []string
	for _, it := range items {
		t, id, ok := strings.Cut(it, " ")
		if !ok || !uuidText.MatchString(t) || !uuidText.MatchString(id) {
			return items, errors.New("restore.json holds an entry that is no pair of ids")
		}
		if _, seen := byTenant[t]; !seen {
			tenants = append(tenants, t)
		}
		byTenant[t] = append(byTenant[t], id)
	}
	sort.Strings(tenants)
	var left []string
	var firstErr error
	finished := map[string]bool{}
	for _, t := range tenants {
		ids := byTenant[t]
		if ctx.Err() != nil { // a stopped run keeps what it did not reach
			for _, id := range ids {
				left = append(left, t+" "+id)
			}
			continue
		}
		for len(ids) > 0 {
			n := min(len(ids), maxRotateArgs)
			chunk := ids[:n]
			ids = ids[n:]
			out, err := h.Run.Run(ctx, "sh", append([]string{h.hostCompose(), "rotate-endpoint", t}, chunk...)...)
			done := map[string]bool{}
			for _, ln := range strings.Split(string(out), "\n") {
				word, id, ok := strings.Cut(strings.TrimSpace(ln), " ")
				if ok && (word == "rotated" || word == "missing") && uuidText.MatchString(id) {
					done[id] = true
				}
			}
			if err != nil && firstErr == nil {
				firstErr = fmt.Errorf("rotate-endpoint failed (%d)", hostops.ExitCode(err))
			}
			for _, id := range chunk {
				if !done[id] {
					left = append(left, t+" "+id)
				} else {
					finished[t+" "+id] = true
				}
			}
			h.say("rotate-endpoint: %d of %d Endpoints of tenant %s are done", len(chunk)-countLeft(left, t, chunk), len(chunk), t)
			if save != nil {
				var rest []string
				for _, it := range items {
					if !finished[it] {
						rest = append(rest, it)
					}
				}
				if err := save(rest); err != nil {
					return rest, errors.Join(firstErr, err)
				}
			}
		}
	}
	if firstErr == nil && ctx.Err() != nil {
		firstErr = ctx.Err()
	}
	return left, firstErr
}

func countLeft(left []string, tenant string, chunk []string) int {
	n := 0
	for _, l := range left {
		for _, id := range chunk {
			if l == tenant+" "+id {
				n++
			}
		}
	}
	return n
}

// panelUnit is the unit that `install --restore` writes and leaves disabled (P6 9.3).
const panelUnit = "ctrlz-panel.service"

// EnablePanelUnit is the last part of step 10 (9.6): a unit that is `disabled` is enabled, so the next reboot brings the panel up. `enabled` and a unit the
// release does not have (`not-found`), a masked one or a static one are left as they are and said so; the owner masked or removed it, and a restore does not
// undo that. Nothing about the unit is a secret.
func (h *RealHost) EnablePanelUnit(ctx context.Context) error {
	out, _ := h.Run.Run(ctx, "systemctl", "is-enabled", panelUnit) // exits 1 for `disabled`; the word is what counts
	switch state := strings.TrimSpace(string(out)); state {
	case "enabled", "enabled-runtime":
		return nil
	case "disabled":
		if _, err := h.Run.Run(ctx, "systemctl", "enable", panelUnit); err != nil {
			return fmt.Errorf("systemctl enable failed (%d)", hostops.ExitCode(err))
		}
		h.say("%s was disabled by install --restore and is enabled now", panelUnit)
		return nil
	default:
		h.say("%s is %q, so it was not enabled: enable it by hand when the panel should start on boot", panelUnit, state)
		return nil
	}
}

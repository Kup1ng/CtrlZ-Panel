package hostops

// The units that start the firewall's run, after the `host` step of an upgrade has put their files in place. A release that repairs
// those files reaches a host on which systemd dropped both units at the last boot, and nothing else starts them before the next one:
// the run that would is started by them (SEC-lab8a-1).

import (
	"context"
	"slices"
)

// enabledStarters is asked BEFORE ApplyHost, whose `enable` would turn a unit a person disabled back into an enabled one. That holds for
// one attempt: a run that was cut after ApplyHost finds the unit enabled when it is started again.
func (e UpgradeEnv) enabledStarters(ctx context.Context) []string {
	var out []string
	for _, u := range firewallStarters() {
		// Fails for a disabled and for a masked unit.
		if _, err := e.Run.Run(ctx, "systemctl", "is-enabled", "--quiet", u); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// startInactive starts those of enabled that are not at work. One that does not start is told and no more: the release is not at fault,
// and rolling it back would start nothing. One that is left stopped is told too: is-enabled fails also when systemd does not answer.
func (e UpgradeEnv) startInactive(ctx context.Context, enabled []string) {
	for _, u := range firewallStarters() {
		if _, err := e.Run.Run(ctx, "systemctl", "is-active", "--quiet", u); err == nil {
			continue
		}
		if !slices.Contains(enabled, u) {
			e.say("upgrade: %s is not active and was not enabled before this step: it was left stopped", u)
			continue
		}
		if _, err := e.Run.Run(ctx, "systemctl", "start", u); err != nil {
			e.say("upgrade: warning: %s is not active and did not start: run `systemctl start %s`", u, u)
		}
	}
}

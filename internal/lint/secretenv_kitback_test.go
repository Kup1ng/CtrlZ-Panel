package lint_test

// The lines of the one-time lab scenario `kitback` (branch tmp-kitback, never merged) that give an environment or only read as
// if they did. The files under scripts/vmlab/kitback/ are the node bundle 6 kit's own scripts, byte for byte but for one
// address and the two hashes of the old binaries, which rollback-real.sh writes itself: the run speaks for the kit only if no
// line of them is changed for this lint, so they are listed. None of the
// assignments carries a credential.
func init() {
	const locale = "the kit's own line: the locale, so that sort and grep read bytes the same way on every node"
	const words = "the kit's own line: shell variables set before a test or another word, or text of a unit file or message; no credential"
	const read = "the kit's own line: a setting of one command (a separator, a locale or a path prefix) on the node; no credential"
	allowedEnvironmentAssignments["scripts/vmlab/kitback/b6-lib.sh"] = map[string]string{
		`b6_unroot() { U_ROOT=$B6_ROOT awk 'BEGIN { r = ENVIRON["U_ROOT"]; n = length(r) } n > 0 && index($0, r) == 1 { $0 = substr($0, n + 1) } { print }'; }`:                                                                                                   read,
		`printf '%s\n' '[Unit]' 'Description=ctrlz-b6-guard' "ConditionPathExists=$S/b6-guard.armed" '[Service]' 'Type=oneshot' 'TimeoutStartSec=40min' 'TimeoutStopSec=120' "ExecStart=/bin/bash -c \"$cmd\"" > "$GUARD_DIR/ctrlz-b6-guard.service" || return 1`: words,
		`printf '%s\n' '[Unit]' 'Description=ctrlz-b6-guard' '[Timer]' 'OnBootSec=3min' 'AccuracySec=1s' '[Install]' 'WantedBy=timers.target' > "$GUARD_DIR/ctrlz-b6-guard.timer" || return 1`:                                                                    words,
		`local m=0 n u`:                       words,
		`local unit=$1 min=$2 h1 h2 h3 h cmd`: words,
		`[ "$(systemctl show "$unit.service" -p Type -p TimeoutStartUSec 2>/dev/null | tr '\n' ' ')" = 'Type=oneshot TimeoutStartUSec=40min ' ] || return 6`: words,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitback/b6-nodechk.sh"] = map[string]string{
		`export LC_ALL=C`: locale,
		`grep '^[<>]' "$S/dirs.diff" | LC_ALL=C sort > "$S/dirs.changed" || true`: read,
		`if [ "$MODE" = b6 ]; then printf '%s\n' '> /var/lib/ctrlz/bundles/node/6 ctrlz-agent:ctrlz 700' '> /var/lib/ctrlz/upgrade ctrlz-agent:ctrlz 700' | LC_ALL=C sort > "$S/dirs.expect"; else : > "$S/dirs.expect"; fi`: read,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitback/b6-rollback.sh"] = map[string]string{
		`export LC_ALL=C`:     locale,
		`local need=$1 n`:     words,
		`local rc=$? u st=''`: words,
		`printf '%s\n' "$o" | while IFS= read -r l; do say "$l"; done`: read,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitback/b6-timers.sh"] = map[string]string{
		`export LC_ALL=C`: locale,
		`write_env() { printf 'unit=%s\narmed=%s\nminutes=%s\n' "$1" "$(b6_now)" "$2" > "$S/b6-timer.env"; }`: words,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitback/b6-upgrade.sh"] = map[string]string{
		`export LC_ALL=C`: locale,
		`got=$(systemctl show ctrlz-b6-boundcheck.service -p Type -p TimeoutStartUSec -p TimeoutStopUSec 2> /dev/null | LC_ALL=C sort | tr '\n' ' ')`: read,
		`[ "$got" = 'TimeoutStartUSec=10min TimeoutStopUSec=3min Type=oneshot ' ] || { echo "UPGRADE_BOUND_NOT_APPLIED properties: $got"; exit 1; }`:  words,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitback/b6-verify.sh"] = map[string]string{
		`export LC_ALL=C`:          locale,
		`while IFS= read -r l; do`: read,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitback/rollback-real.sh"] = map[string]string{
		`export LC_ALL=C`: locale,
	}
	allowedEnvironmentAssignments["scripts/vmlab/steps-kitback.sh"] = map[string]string{
		`CTRLZ_LAB_NODE=1 bash /root/kitback/rollback-real.sh /root/kitback "$1" "$2" "$3" "$4" </dev/null >/root/kitback/real.out 2>&1`: "the lab marker that rollback-real.sh refuses to start without, a switch with no credential",
	}
}

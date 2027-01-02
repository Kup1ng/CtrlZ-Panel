package lint_test

// The lines of the one-time lab scenarios of the bundle 7 night kit (branch tmp-kitnight, never merged) that give an environment
// or only read as if they did. The files under scripts/vmlab/kitnight/ are the kit's own, byte for byte but for the lab
// placeholders that kit-diff.md names: the run speaks for the kit only if no line of them is changed for this lint, so they are
// listed. None of the assignments carries a credential.
func init() {
	const kit = "the kit's own line: shell variables or a setting of one command (a separator, a locale, a state directory, an ssh timeout), or text of a unit file or message; no credential"
	const helper = "a line of the kit's helper on the panel: a setting of one command or shell variables; no credential"
	const lab = "a line of the lab's own script: shell variables, or the text of a lab reading without any credential"
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-baseline.sh"] = map[string]string{
		`export LC_ALL=C`: kit,
		`local ip=__LAB_N1__ host=${2:-ctrlz-panel} o i`: kit,
		`local k=$1 o=$(( 3 - $1 )) so`:                  kit,
		`grep -q -x "tree=$TREE" "$MARK/accepted-n$N" 2> /dev/null && [ $(( $(now) - e )) -le 21600 ] || { WHY='the accepted word is not of this build or is older than 6 h'; return 1; }`: kit,
		`[ "$N" = 1 ] || ! grep -q -x "tree=$TREE" "$MARK/accepted-n1" 2> /dev/null || { WHY='node1 is accepted and node2 does not go back alone'; return 1; }`:                            kit,
		`[ "$EXPECT" != 7 ] || printf 'tree=%s\nepoch=%s\n' "$TREE" "$(now)" > "$MARK/baseline-n$N.ok"`:                                                                                    kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-enc.sh"] = map[string]string{
		`local phase=$1 r=$2 a ip k lbl v key val miss`: kit,
		`local phase=$1 r ct co mt mo`:                  kit,
		`local phase=$1 k pre now`:                      kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-lib.sh"] = map[string]string{
		`b7_unroot() { U_ROOT=$B7_ROOT awk 'BEGIN { r = ENVIRON["U_ROOT"]; n = length(r) } n > 0 && index($0, r) == 1 { $0 = substr($0, n + 1) } { print }'; }`:                                                                                                   kit,
		`printf '%s\n' '[Unit]' 'Description=ctrlz-b7-guard' "ConditionPathExists=$S/b7-guard.armed" '[Service]' 'Type=oneshot' 'TimeoutStartSec=40min' 'TimeoutStopSec=120' "ExecStart=/bin/bash -c \"$cmd\"" > "$GUARD_DIR/ctrlz-b7-guard.service" || return 1`: kit,
		`printf '%s\n' '[Unit]' 'Description=ctrlz-b7-guard' '[Timer]' 'OnBootSec=3min' 'AccuracySec=1s' '[Install]' 'WantedBy=timers.target' > "$GUARD_DIR/ctrlz-b7-guard.timer" || return 1`:                                                                    kit,
		`local m=0 n u`:                       kit,
		`local unit=$1 min=$2 h1 h2 h3 h cmd`: kit,
		`[ "$(systemctl show "$unit.service" -p Type -p TimeoutStartUSec 2>/dev/null | tr '\n' ' ')" = 'Type=oneshot TimeoutStartUSec=40min ' ] || return 6`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-node.sh"] = map[string]string{
		`export LC_ALL=C`:                         kit,
		`while IFS= read -r l || [ -n "$l" ]; do`: kit,
		`ALLOW_RE='^(__LAB_NET__.(__LAB_HOSTS__)|192.168.[0-9]+.[0-9]+|10.[0-9]+.[0-9]+.[0-9]+|100.64.[0-9]+.[0-9]+|169.254.[0-9]+.[0-9]+|172.(1[6-9]|2[0-9]|3[01]).[0-9]+.[0-9]+|203.0.113.[0-9]+|127.[0-9]+.[0-9]+.[0-9]+|0.0.0.0|224.0.0.0)$' \`: kit,
		`local s=$1 raw a=''; shift`: kit,
		`while IFS= read -r l; do`:   kit,
		`local step=$1 i; shift`:     kit,
		`out=$(PT=${PT:-30} pssh "$1" < /dev/null 2> /dev/null) && { printf '%s\n' "$out"; return 0; }`: kit,
		`PT=30 pssh "${HELP}{ [ \"\$(cat $2.start 2>/dev/null)\" = $PTOKEN ] || { rm -f $2 $2.done $2.start; nohup bash -c 'bash /root/stage/p4b-probe.sh $1 5 $2; echo $PTOKEN > $2.done' > /dev/null 2>&1 < /dev/null & echo $PTOKEN > $2.start; }; }" < /dev/null > /dev/null 2>&1 && return 0`: kit,
		`local bound=$(( $1 * 10 + 30 )) end r`:                                          kit,
		`r=$(PT=20 pssh "head -c 100 $2.done" < /dev/null 2> /dev/null | tr -d ' \r\n')`: kit,
		`node_truth() { local i; for i in 1 2 3; do NT=30 pinned b7-timers.sh truth > /dev/null; case $PRC in 255|124) [ "$i" = 3 ] || dsleep 5;; *) break;; esac; done; TRUTH=$(printf '%s\n' "$POUT" | grep '^NODE_TRUTH ' | tail -1); TRUTH_OK=0; [ "$PRC" = 0 ] && [ -n "$TRUTH" ] && TRUTH_OK=1; return 0; }`: kit,
		`local why=$1 inner rc n log end ns`: kit,
		`NT=2700 nssh "systemd-run --unit=ctrlz-b7-rollback-manual --wait --collect --property=Type=oneshot --property=TimeoutStartSec=40min --property=TimeoutStopSec=120 /bin/bash -c \"$inner\"" < /dev/null > /dev/null 2>&1`:                                                                    kit,
		`log=$(nssh 's='"$ns"'; for f in $(ls -t /root/stage/b7-rollback.*.log 2>/dev/null); do e=${f##*b7-rollback.}; e=${e%.log}; [ "$e" -ge "$s" ] 2>/dev/null || continue; grep -q "^ROLLBACK_START mode=manual" "$f" || continue; tail -n 60 "$f"; break; done' < /dev/null 2> /dev/null | rd)`: kit,
		`local rc=$? t`: kit,
		`! grep -q -x "tree=$B7_TREE" "$STATE/accepted-n1" 2> /dev/null || stop0 'NODE1_ALREADY_ACCEPTED nothing was done'`:                                                                                                     kit,
		`grep -q -x "tree=$B7_TREE" "$STATE/accepted-n2" 2> /dev/null || stop0 'NODE2_NOT_ACCEPTED node2 has no accepted word of this build: node1 is not touched'`:                                                             kit,
		`panel_hhmm() { local v i; for i in 1 2 3; do v=$(PT=20 pssh 'date -u +%H%M' < /dev/null 2> /dev/null | tr -d ' \r\n'); case $v in [0-2][0-9][0-5][0-9]) echo "$v"; return 0;; esac; [ "$i" = 3 ] || dsleep 5; done; }`: kit,
		`d01_snap() { ( cd "$HERE/srvtest-b7" && SRV_STATE="$D01STATE" SRV_LOGDIR="$HERE/srvtest-b7/logs" bash d01-domain-snap.sh snap "$1" __LAB_ZONE__ zoneA ) 2>&1; }`:                                                       kit,
		`PT=90 pssh "ip=$1; N=ns1.__LAB_ZONE__; Q=AAABAAABAAAAAAAAB2V4YW1wbGUDY29tAAABAAE`:                                                                                                                                      kit,
		`raw=$(PT=120 pssh "${HELP}bash /root/stage/p4b-pairgate.sh" < /dev/null 2>&1; echo "@@rc=$?"); rc=${raw##*@@rc=}; raw=$(printf '%s' "${raw%@@rc=*}" | rd)`:                                                             kit,
		`raw=$(PT=30 pssh "${HELP}{ . /root/stage/p4b.sh; psqlro \"select version_info->>'node_version', version_info->>'root_version', (last_heartbeat_at > to_timestamp($E)), extract(epoch from now() - last_heartbeat_at)::int, (select extract(epoch from now() - last_heartbeat_at)::int from ctrlz.nodes where slot=$oslot and status='active'), version_info->>'isolated', version_info->>'quarantined', version_info->>'spool_dropped_rows' from ctrlz.nodes where slot=$slot and status='active'\"; }" < /dev/null 2> /dev/null; echo "@@rc=$?")`: kit,
		`IFS='|' read -r _ _ _ HAGE OAGE HISO HQUAR HDROP <<EOT`: kit,
		`PT=30 pssh "${HELP}{ . /root/stage/p4b.sh; psqlro \"select count(*) from ctrlz.free_dns_counter_batches b join ctrlz.nodes n on n.id = b.node_id where n.slot=$slot and n.status='active' and b.received_at > $1\"; }" < /dev/null 2> /dev/null | tr -d ' \r' | tail -1 | grep -E '^[0-9]+$' || true`: kit,
		`ship_raw=$(N=$N timeout 900 bash "$HERE/b7-ship.sh" 2>&1); ship_rc=$?; printf '%s\n' "$ship_raw" | rd`: kit,
		`if [ "$N" = 1 ]; then TN=2 rearm 60 || { TN=1; untouched_stop COUPLE_TIMER_NOT_ARMED; }; TN=1; fi`:     kit,
		`NT=900 pinned b7-upgrade.sh`: kit,
		`T9=$(PT=20 pretry 'date +%s' | tr -d ' \r\n'); case $T9 in ''|*[!0-9]*) T9=-;; esac`:                                                                                       kit,
		`if [ "$st" = 'versions=5 binary=old' ]; then untouched_stop "NODE${N}_UPGRADE_FAILED"; fi`:                                                                                 kit,
		`if [ "$UNKNOWN9" = 1 ] && [ "$st" = 'versions=7 binary=b7' ]; then rec N SSH_LOST "ssh returned $UPRC in the upgrade but the node reads '$st': it completed"`:              kit,
		`NT=300 reread 11 b7-verify.sh "$BV" || true`:                                                                                                                               kit,
		`s5raw=$( ( cd "$HERE/srvtest-b7" && SRV_STATE="$D01STATE" SRV_LOGDIR="$HERE/srvtest-b7/logs" bash s05-unbound-e2e.sh ) 2>&1 ); s5rc=$?; s5=$(printf '%s\n' "$s5raw" | rd)`: kit,
		`if ! NT=700 reread 17 b7-nodechk.sh nts; then :`:                                                                                                                           kit,
		`local pr=$1 ff=$2 l c w t nc nf ok`:                                                                                                                                        kit,
		`printf '%s\n' "$pr" | while IFS= read -r l; do case $l in FINDING\ *) echo "${l#FINDING }";; esac; done > "$ff"`:                                                           kit,
		`PT=60 pretry "cat $PROBE" | tr -d '\r' > "$STATE/probe-b7-n$N.txt"`:                                                                                                        kit,
		`if ! TN=2 rearm 45; then TN=1; rec A COUPLE_TIMER_NOT_ARMED "node2's couple timer could not be renewed for the soak: the soak is skipped"; return 1; fi`:                   kit,
		`fq=$(PT=60 pretry "for i in 1 2 3 4 5; do dig +time=2 +tries=1 @$FREE example.com A 2>&1 | grep -q 'status: NOERROR' && echo FREEQ_OK; sleep 1; done")`:                    kit,
		`PT=60 pretry "cat $SOAK_PROBE" | tr -d '\r' > "$STATE/probe-b7-n$N-soak.txt"`:                                                                                              kit,
		`accept_marker() { printf 'tree=%s\nepoch=%s\n' "$B7_TREE" "$(now)" > "$STATE/accepted-n$N"; }`:                                                                             kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-nodechk.sh"] = map[string]string{
		`export LC_ALL=C`: kit,
		`grep '^[<>]' "$S/dirs.diff" | LC_ALL=C sort > "$S/dirs.changed" || true`:                                                                       kit,
		`{ echo '> /var/lib/ctrlz/bundles/node/7 ctrlz-agent:ctrlz 700'; [ "$had_upg" = 1 ] || echo "> $upg_dir"; } | LC_ALL=C sort > "$S/dirs.expect"`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-pins-gen.sh"] = map[string]string{
		`grep -q -x "ANCHOR=$anchor" b7-node.sh || { echo 'the anchor was not written into b7-node.sh'; exit 1; }`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-probe.sh"] = map[string]string{
		`export LC_ALL=C`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-rollback.sh"] = map[string]string{
		`export LC_ALL=C`:     kit,
		`local need=$1 n`:     kit,
		`local rc=$? u st=''`: kit,
		`printf '%s\n' "$o" | while IFS= read -r l; do say "$l"; done`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-ship.sh"] = map[string]string{
		`while IFS= read -r l || [ -n "$l" ]; do`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-sums.sh"] = map[string]string{
		`} | LC_ALL=C sort | while IFS= read -r f; do printf '%s  %s\n' "$(sha256sum < "$f" | cut -c1-64)" "$f"; done > SHA256SUMS`:                                                                             kit,
		`( cd srvtest-b7 && for f in $(ls -1 *.sh | LC_ALL=C sort); do printf '%s  %s\n' "$(sha256sum < "$f" | cut -c1-64)" "$f"; done > SHA256SUMS && echo "ANCHOR7 $(sha256sum < SHA256SUMS | cut -c1-64)" )`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-timers.sh"] = map[string]string{
		`export LC_ALL=C`: kit,
		`write_env() { printf 'unit=%s\narmed=%s\nminutes=%s\n' "$1" "$(b7_now)" "$2" > "$S/b7-timer.env"; }`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-upgrade.sh"] = map[string]string{
		`export LC_ALL=C`: kit,
		`got=$(systemctl show ctrlz-b7-boundcheck.service -p Type -p TimeoutStartUSec -p TimeoutStopUSec 2> /dev/null | LC_ALL=C sort | tr '\n' ' ')`: kit,
		`[ "$got" = 'TimeoutStartUSec=10min TimeoutStopUSec=3min Type=oneshot ' ] || { echo "UPGRADE_BOUND_NOT_APPLIED properties: $got"; exit 1; }`:  kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/b7-verify.sh"] = map[string]string{
		`export LC_ALL=C`:          kit,
		`while IFS= read -r l; do`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/check.sh"] = map[string]string{
		`LISTED=$(sed -E 's/^[0-9a-f]{64} [ *]//' "$HERE/SHA256SUMS" | LC_ALL=C sort)`: kit,
		`PRESENT=$( cd "$HERE" && { find . -maxdepth 1 -type f | sed 's#^[.]/##' | grep -E '[.](sh|js|mjs|env|ps1|py|md)$' || true; [ ! -d proof ] || find proof -type f ! -path 'proof/logs/*'; [ ! -d labcopy ] || find labcopy -type f; } | LC_ALL=C sort )`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/proof/linux/rollback-real.sh"] = map[string]string{
		`export LC_ALL=C`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/srvtest-b7/check.sh"] = map[string]string{
		`while IFS= read -r line; do`: kit,
		`while IFS= read -r f; do`:    kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/srvtest-b7/d01-domain-snap.sh"] = map[string]string{
		`local zone=$1 vmode=$2 n port d cnt leaf ca vca p t`: kit,
		`printf 'serial=%s\nca_fp=%s\nnotafter=%s\n' "$(openssl x509 -in "$leaf" -noout -serial | cut -d= -f2)" "$(openssl x509 -in "$ca" -noout -fingerprint -sha256 | cut -d= -f2)" "$(openssl x509 -in "$leaf" -noout -enddate | cut -d= -f2)" >"$STATE/zone-$TAG-$n.env"`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/srvtest-b7/lib.sh"] = map[string]string{
		`export ALLOW_RE`:                            kit,
		`export ALLOW6_RE`:                           kit,
		`local c=" $1 " t`:                           kit,
		`print("v6m_whole=" + str(whole))`:           kit,
		`print("v6m_entries=" + str(entries))`:       kit,
		`local n=$1 peers M whole ents a pubwant=no`: kit,
		`local rc=$? i bad=0`:                        kit,
		`local n=$1 ip o`:                            kit,
		`local n=$1 old to ep rec`:                   kit,
		`printf 'from=%s\nto=%s\nepoch=%s\nsource=node-record\n' "$old" "$to" "$ep" >"$STATE/agent-pid-$n.env"`:                                            kit,
		`printf 'from=%s\nto=%s\nepoch=%s\n' "$old" "$(rx "$n" "systemctl show -p MainPID --value ctrlz-agent")" "$(date +%s)" >"$STATE/agent-pid-$n.env"`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/srvtest-b7/s01-baseline.sh"] = map[string]string{
		`printf 'panel_disk_free_gb=%s\npanel_mem_avail_mb=%s\n' "$D" "$R" >>"$OUTENV"`: kit,
		`printf 'ZONE=%s\n' "$ZONE" >>"$OUTENV"`:                                        kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/kit/srvtest-b7/s02-static-reads.sh"] = map[string]string{
		`printf 'nstat=%s\nconntrack=%s\nv6_global=%s\n' "$(lineof "$S" nstat)" "$(lineof "$S" conntrack)" "$(lineof "$S" v6_global)" >"$STATE/nstat-$n.env"`: kit,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/panel/d82.sh"] = map[string]string{
		`psqlro() { dc exec -T -u postgres -e PGOPTIONS='-c default_transaction_read_only=on' postgres psql -d ctrlz -X -At -F '|' -c "$1"; }`: helper,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/panel/p4b-probecount.sh"] = map[string]string{
		`export LC_ALL=C`: helper,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnight/panel/p4b.sh"] = map[string]string{
		`export LC_ALL=C`: helper,
		`psqlro() { dcw exec -T -u postgres -e PGOPTIONS='-c default_transaction_read_only=on' postgres psql -d ctrlz -X -At -F '|' -c "$1" </dev/null; }`: helper,
		`kept() ( export LC_ALL=C; cd /opt/ctrlz; for p in secrets deploy/compose/.env deploy/compose/.env.domain-apply.lock deploy/bundles/root.json deploy/bundles/node deploy/chrony/nts deploy/chrony/nts-mark; do find "$p" -printf '%p %u:%g %m %s\n'; done | sort; getfacl -p -R deploy/chrony/nts 2>/dev/null; find secrets deploy/compose/.env deploy/chrony/nts deploy/bundles/root.json deploy/bundles/node -type f -exec sha256sum {} + 2>/dev/null | sort -k2 )`: helper,
	}
	allowedEnvironmentAssignments["scripts/vmlab/kitnightlib.sh"] = map[string]string{
		`CTRLZ_LAB_NODE=1 bash /root/kitback/rollback-real.sh /root/kitback manual full "$3" "$4" </dev/null >/root/kitback/real.out 2>&1 || rc=$?`: lab,
		`kn_run() { env -i PATH="$KN_W/bin:$PATH" HOME="$KN_W/home" LC_ALL=C "$@"; }`:                                                               lab,
		`local in=${VMLAB_INPUTS:-$REL/inputs} commit files bv`:                                                                                     lab,
		`(cd node-bundle-7 && LC_ALL=C find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum |`:                                            lab,
		`while IFS= read -r f; do kn_fill "$f"; done < <(find "$KN_K" "$KN_W/panel" -type f -name '*.sh')`:                                          lab,
		`kn_run P6_PINS="$KN_W/pins-p6.env" bash "$KN_K/b7-pins-gen.sh" 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/sums.out"`:                       lab,
		`printf 'want=1.14.0/5\nwant_n2=1.14.0/5\n' >"$st/node-release-want.env"`:                                                                   lab,
		`echo 'version=lab' >"$st/xray-kept-n1.env"`:                                                                                                lab,
		`echo 'version=lab' >"$st/xray-kept-n2.env"`:                                                                                                lab,
		`local case=$1 rc=0 from`: lab,
	}
	allowedEnvironmentAssignments["scripts/vmlab/steps-kitnightback.sh"] = map[string]string{
		`local r=$1 how=$2 what=$3 other=node1 rc=0 f`: lab,
		`CTRLZ_LAB_NODE=1 bash /root/kitnight/rollback-real.sh /root/kitnight "$2" "$3" "$4" "$5" </dev/null >/root/kitnight/real.out 2>&1 || rc=$?`: lab,
	}
}

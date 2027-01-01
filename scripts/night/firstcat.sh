#!/bin/sh
# The words of the first catalogue night (NR11): every command of docs/runbooks/first-catalogue.md that the night, or the way
# back, types on a server. This file is their one source. The scenario firstcat of the VM lab (scripts/vmlab/steps-firstcat.sh)
# copies it to its machines and calls these words, and the night's kit carries it by its hash, so that the night types what
# the lab typed. Change a command here and in the runbook together: the lines between `# runbook: block` and
# `# runbook: end`, the three statements between `<<'SQL'` and `SQL` and the one-line words are the runbook's, byte for byte, and
# TestNightWordsAreTheRunbooks holds them to each other.
#
# Source it as root: on the panel for every word but `aside`, `aside_end`, `aside_drop`, `node_log` and `dns_restart`, which
# are typed on a node. D1 and D2, the DNS addresses of node1 and node2, and NAMES, the names `names` asks, come from
# outside, as do the bundle file and its version: no site is named here.

# ---- section 4: the read-outs and the probe ------------------------------------------------------------------------------
# runbook: block
HC=/opt/ctrlz/current/scripts/host-compose.sh
db() { docker exec -u postgres -e PGOPTIONS='-c default_transaction_read_only=on' \
  "$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=postgres)" \
  psql -d ctrlz -X -At -F '|' -c "$1" </dev/null; }
# The bundles are read from the database: the admin container can write into the open inbox, so it may not be the one that
# says what came in. bundles_all is every kind: nothing but the night's own may come in while the inbox is open.
bundles()  { db "select kind, version, state, error_code from ctrlz.bundles where kind = 'services' order by version"; }
bundles_all() { db "select kind, version, state, error_code from ctrlz.bundles order by kind, version"; }
versions() { db "select version, state from ctrlz.catalog_versions order by version desc limit 5"; }
base()     { db "select source_id, state, reasons from ctrlz.catalog_revisions order by source_id"; }
nodes()    { db "select n.slot, n.status, n.dns_withdrawn, n.version_info->>'catalog_version', n.applied_seq, round(extract(epoch from now()-n.last_heartbeat_at)) from ctrlz.nodes n where n.status='active' order by n.slot"; }
alerts()   { db "select kind, severity, count(*) from ctrlz.alerts where resolved_at is null group by 1,2 order by 1"; }
names()    { for h in "$D1" "$D2"; do for n in ${NAMES:?set it, see below}; do
  echo "$h $n [$(dig +time=2 +tries=2 +short "$n" A @"$h" | tr '\n' ' ')]"; done; done; }
P=/root/firstcat-night/probe     # one question a second to each node; it ends by itself after 2 hours
probe_start() { mkdir -p $P; n=0; for h in "$D1" "$D2"; do n=$((n+1)); H=$h nohup timeout 7200 sh -c 'while :; do
  echo "$(date -u +%T) $(dig +time=1 +tries=1 example.org A @"$H" | grep -oE "status: [A-Z]+" || echo LOST)"; sleep 1; done' >$P/node$n 2>/dev/null </dev/null & echo $! >>$P/pids; done; }
probe_read()  { for n in 1 2; do echo "node$n asked=$(wc -l <$P/node$n) lost=$(grep -cE 'LOST|SERVFAIL|REFUSED' $P/node$n)"; grep -E 'LOST|SERVFAIL|REFUSED' $P/node$n | tail -6; done; }
probe_stop()  { kill $(cat $P/pids); }
# runbook: end

# ---- the night's own commands (section 2 step 7, section 4 steps 0, 1, 3, 4, 5a and 10) -----------------------------------
night_backup() { sudo /usr/local/sbin/ctrlz backup run base; }
night_verify() { sudo /usr/local/sbin/ctrlz bundle verify "$1"; }
night_import() { sudo /usr/local/sbin/ctrlz bundle import "$1"; }
night_doctor() { sudo /usr/local/sbin/ctrlz doctor; }
night_remove() { rm -r /root/firstcat-night; }
# `alerts` prints a kind, and the kind `compiler` covers many causes: on this night only catalog_missing is expected.
compiler_reasons() { db "select params->>'reason' from ctrlz.alerts where kind = 'compiler' and resolved_at is null order by 1"; }
# The admin container may write into an open inbox, so a name there is hostile: `ls -b` and inbox_files below escape what a terminal
# would obey.
inbox_list() { ls -lab /srv/ctrlz/inbox; }
inbox_empty() { ls -Ab /srv/ctrlz/inbox; }
inbox_open() { chown 65532:65532 /srv/ctrlz/inbox && chmod 0700 /srv/ctrlz/inbox; }
inbox_close() { chown root:65532 /srv/ctrlz/inbox && chmod 0750 /srv/ctrlz/inbox; }
# A closed inbox is still imported from, so what is found in one is moved out, not left: only root can change the directory then,
# and the files stay as evidence. `find` hands the names over, so that none is typed and none that begins with a dot is missed.
inbox_aside() { install -d -m 0700 /root/firstcat-inbox && find /srv/ctrlz/inbox -mindepth 1 -maxdepth 1 -exec mv -t /root/firstcat-inbox -- {} +; }
# A file already in the inbox: whose copy it is. The verdict is first, so that no name can stand in its place; only a plain file
# named as the product names a bundle can be a release's copy, and every other byte a terminal would obey is printed as `?`.
inbox_files() {
# runbook: block
for f in /srv/ctrlz/inbox/* /srv/ctrlz/inbox/.[!.]* /srv/ctrlz/inbox/..?*; do [ -e "$f" ] || [ -L "$f" ] || continue
  n=${f##*/} h=${n%.ctrlz} m=
  case $h in *[!0123456789abcdef]*) ;; *) if [ ${#h} = 64 ] && [ "$n" = "$h.ctrlz" ] && [ -f "$f" ] && [ ! -L "$f" ]; then
    for b in /opt/ctrlz/releases/*/bundles/*.ctrlz; do cmp -s "$f" "$b" && m=$b; done; fi ;; esac
  printf '%s %s\n' "${m:-UNKNOWN}" "$(printf %s "$n" | LC_ALL=C tr -c '[:print:]' '?')"; done
# runbook: end
}

# ---- the way back (sections 5 and 6) ---------------------------------------------------------------------------------------
health() { sh $HC health; }
node_log() { journalctl -u ctrlz-agent -u ctrlz-dns --since "-30 min" -g catalog_; }
dns_restart() { systemctl restart ctrlz-dns; }
# Set the catalogue aside, on one node.
aside() {
# runbook: block
install -d -m 0700 /root/firstcat-aside && mv /var/lib/ctrlz/catalog/* /root/firstcat-aside/ && systemctl restart ctrlz-dns   # never ctrlz-agent
# runbook: end
}
# To end it by day, and once the names are seen right, what was set aside goes.
aside_end() { systemctl restart ctrlz-agent; }
aside_drop() { rm -r /root/firstcat-aside; }

# ---- section 5: the day's reading, counts only -----------------------------------------------------------------------------
reading_day() { db "$(cat <<'SQL'
select 'service', action, coalesce(target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.profile_services where enabled group by 2,3
union all select 'rule', action, coalesce(target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.rules where enabled and action='redirect' group by 2,3
union all select 'folder', action, coalesce(target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.rule_folders where action='redirect' group by 2,3
union all select 'default', default_action, coalesce(default_target_kind,'-'), count(*), count(distinct tenant_id) from ctrlz.profile_options where default_action='redirect' group by 2,3
union all select 'safe', 'safe_search', '-', count(*), count(distinct tenant_id) from ctrlz.profile_options where safe_search
union all select 'safe', 'youtube', '-', count(*), count(distinct tenant_id) from ctrlz.profile_options where restricted_youtube
union all select 'filter', filter_id, '-', count(*), count(distinct tenant_id) from ctrlz.profile_filters where enabled group by 2;
SQL
)"; }
reading_stop() { db "$(cat <<'SQL'
-- "stop": saved Redirects to a location | wide Redirects to an IP or a host | exit configs on any node
with r(kind, wide) as (
  select target_kind, false from ctrlz.profile_services where enabled and action='redirect'
  union all select target_kind, match_kind<>'domain' or negated from ctrlz.rules where enabled and action='redirect'
  union all select target_kind, true from ctrlz.rule_folders where action='redirect'
  union all select default_target_kind, true from ctrlz.profile_options where default_action='redirect')
select count(*) filter (where kind in ('location','auto','random')), count(*) filter (where kind in ('ip','host') and wide),
  (select count(*) from ctrlz.node_location_configs where enabled) from r;
SQL
)"; }
reading_rows() { db "$(cat <<'SQL'
-- "rows" of section 1
select count(*), min(origin), max(origin) from ctrlz.catalog_no_redirect_domain;
SQL
)"; }

# shellcheck shell=bash
# panel.sh - what lab.sh reads from the panel. Sourced by lab.sh after the library of the server test kit, whose rx, say and ZONE
# it uses. Every function here only reads. Nothing prints an address or a secret.
#
# Why the figures are these (learnt on the first runs, Plan.md D132 and D137): a CPU pressure read for the whole system also
# counts the lab's own throttling as a stall, so the ceilings are on the live hub's own cgroup, which is what the hub's failover
# prober waits on; and a panel is never idle, so its idle is measured before the start and the ceilings are relative to it.

# rows "name|status|health|restarts|oomkilled", health empty for a container with no health check.
live_view() { rx panel "docker inspect --format '{{.Name}}|{{.State.Status}}|{{if .State.Health}}{{.State.Health.Status}}{{end}}|{{.RestartCount}}|{{.State.OOMKilled}}' $LIVE_IDS" 2>/dev/null; }
live_ids() { rx panel "cd $CD && docker compose -p ctrlz ps -q | tr '\n' ' '" 2>/dev/null; }
live_bad() { printf '%s\n' "$1" | awk -F'|' 'NF>=5 && ($2!="running" || ($3!="" && $3!="healthy") || $5=="true")' | wc -l | tr -d ' '; }
live_restarts() { printf '%s\n' "$1" | awk -F'|' 'NF>=5 {print $1 "=" $4}' | sort | tr '\n' ' '; }

# guard_dirs: "name dir" for the cgroups of the hub, the worker, the live ClickHouse and Postgres, relative to /sys/fs/cgroup.
guard_dirs() {
  rx panel "docker inspect --format '{{.Name}} {{.Id}}' $LIVE_IDS | while read n i; do case \$n in /ctrlz-hub-1|/ctrlz-worker-1|/ctrlz-clickhouse-1|/ctrlz-postgres-1) for d in /sys/fs/cgroup/system.slice/docker-\$i.scope /sys/fs/cgroup/docker/\$i; do [ -r \$d/cpu.pressure ] && { echo \${n#/} \${d#/sys/fs/cgroup/}; break; }; done ;; esac; done" 2>/dev/null
}
# cg_of NAME LINES: only a plain relative path is accepted, since it goes into a later command.
cg_of() { printf '%s\n' "$2" | awk -v n="$1" '$1==n && $2 ~ /^[A-Za-z0-9._\/-]+$/ {print $2; exit}'; }

# live_weight: the smallest CPU weight of the live containers. A cgroup with no cpu controller has the kernel's default, 100.
live_weight() {
  rx panel "docker inspect --format '{{.Id}}' $LIVE_IDS | while read i; do for d in /sys/fs/cgroup/system.slice/docker-\$i.scope /sys/fs/cgroup/docker/\$i; do [ -d \$d ] && { cat \$d/cpu.weight 2>/dev/null || echo 100; break; }; done; done" 2>/dev/null |
    awk '$1 ~ /^[0-9]+$/ { if (n == 0 || $1 + 0 < m) m = $1 + 0; n++ } END { if (n) print m, n; else print "0 0" }'
}
scratch_id() { rx panel "docker ps -q --no-trunc --filter name=$CTR | head -1" 2>/dev/null | awk '$1 ~ /^[0-9a-f]+$/ {print $1; exit}'; }
# cg_of_id ID: the cgroup directory of a container, relative to /sys/fs/cgroup.
cg_of_id() {
  rx panel "for d in /sys/fs/cgroup/system.slice/docker-$1.scope /sys/fs/cgroup/docker/$1; do [ -r \$d/cpu.weight ] && { echo \${d#/sys/fs/cgroup/}; break; }; done" 2>/dev/null |
    awk '$1 ~ /^[A-Za-z0-9._\/-]+$/ {print $1; exit}'
}
# scope_read FILE: one file of the cgroup of the running test process.
scope_read() {
  rx panel "for p in \$(pgrep -x hubingest.test | head -1); do sed -n 's/^0:://p' /proc/\$p/cgroup | head -1 | while read -r g; do cat /sys/fs/cgroup\$g/$1; done; done" 2>/dev/null
}

# srv NODE: the advertised flag the agent writes. probe_ms NODE: the time of one TCP DNS question for the node's own name, asked
# from the panel; 9999 when it did not answer. Together they stand in for the hub's failover prober, which runs on this panel.
srv() { rx "$1" "cat /var/lib/ctrlz/serving 2>/dev/null | tr -d '[:space:]'" 2>/dev/null; }
probe_ms() {
  local o ms ip
  ip=$(dns_ip "$1") || { echo 9999; return 0; }
  o=$(rx panel "dig +tcp +time=2 +tries=1 +noall +answer +stats ns1.$ZONE A @$ip" 2>/dev/null)
  printf '%s' "$o" | grep -q -E '[[:space:]]IN[[:space:]]+A[[:space:]]+[0-9.]+' || { echo 9999; return 0; }
  ms=$(printf '%s' "$o" | awk '/Query time/ {print $4; exit}')
  echo "${ms:-9999}"
}

load1_of() { rx panel "cut -d' ' -f1 /proc/loadavg"; }
memavail() { rx panel "awk '/MemAvailable/{print int(\$2/1024)}' /proc/meminfo"; }
disk_free_g() { rx panel "df -BG --output=avail / | tail -1 | tr -dc 0-9"; }
clocksource() { rx panel "cat /sys/devices/system/clocksource/clocksource0/current_clocksource 2>/dev/null || echo unknown" | head -1; }
# dpic: the Docker picture that the end must give back.
dpic() {
  rx panel "echo images=\$(docker images -q | sort -u | wc -l) volumes=\$(docker volume ls -q | sort | sha256sum | cut -c1-12) networks=\$(docker network ls --format '{{.Name}}' | sort | sha256sum | cut -c1-12) containers=\$(docker ps -aq | wc -l) lab=\$(docker ps -a --filter name=$CTR --format '{{.Names}}' | wc -l)"
}
# nft_hash: the firewall's rules with no counters and no set elements, so that a rule added, removed or moved changes it and
# traffic does not. A network made and removed must leave it as it was.
nft_hash() { rx panel "nft -s -t list ruleset | sha256sum | cut -c1-64" 2>/dev/null; }
nft_rules() { rx panel "nft -s -t list ruleset | wc -l" 2>/dev/null; }
live_unhealthy() { rx panel "cd $CD && docker compose -p ctrlz ps --format '{{.Name}}|{{.Health}}|{{.State}}' | awk -F'|' '\$3!=\"running\" || (\$2!=\"\" && \$2!=\"healthy\")' | wc -l"; }

# lab_snap: one call for everything the watcher reads each poll. Seventeen fields: load1, MemAvailable MB, system pressure avg10
# and avg60, root free GB, then avg10 and avg60 of the hub, the worker, the live ClickHouse and Postgres cgroups, then CPU
# microseconds and peak bytes of the scratch ClickHouse and of the test's scope. "na" is a figure that could not be read; an
# empty path is "na na" and never the root cgroup.
LAB_SNAP_SH=$(cat <<'EOS' | tr '\n' ' '
s() { [ -n "$1" ] && [ -r /sys/fs/cgroup/$1/cpu.pressure ] && awk '/^some/{split($2,a,"="); split($3,b,"="); print a[2], b[2]; f=1} END{if (!f) print "na na"}' /sys/fs/cgroup/$1/cpu.pressure || echo na na; };
u() { [ -n "$1" ] && [ -r /sys/fs/cgroup/$1/cpu.stat ] && echo $(awk '/^usage_usec/{c=$2} END{print c+0}' /sys/fs/cgroup/$1/cpu.stat) $(cat /sys/fs/cgroup/$1/memory.peak 2>/dev/null || echo na) || echo na na; };
p=$(pgrep -x hubingest.test | head -1); GX=; [ -n "$p" ] && GX=$(sed -n 's/^0:://p' /proc/$p/cgroup 2>/dev/null | head -1); GX=${GX#/};
echo $(cut -d' ' -f1 /proc/loadavg) $(awk '/MemAvailable/{print int($2/1024)}' /proc/meminfo) $(awk '/^some/{split($2,a,"="); split($3,b,"="); print a[2], b[2]}' /proc/pressure/cpu) $(df -BG --output=avail / | tail -1 | tr -dc 0-9) $(s "$1") $(s "$2") $(s "$3") $(s "$4") $(u "$5") $(u "$GX")
EOS
)
lab_snap() { rx panel "set -- '${CGHUB:-}' '${CGWORKER:-}' '${CGCHLIVE:-}' '${CGPG:-}' '${CGCH:-}'; $LAB_SNAP_SH" 2>/dev/null; }

# idle_read: "avg10 avg60 avg300 cpu_total cpu_idle cpu_steal hub_avg60", read with no lab running.
idle_read() { rx panel "set -- '${CGHUB:-}'; echo \$(awk '/^some/{split(\$2,a,\"=\"); split(\$3,b,\"=\"); split(\$4,c,\"=\"); print a[2], b[2], c[2]}' /proc/pressure/cpu) \$(awk '/^cpu /{t=0; for(i=2;i<=NF;i++) t+=\$i; print t, \$5+\$6, \$9}' /proc/stat) \$([ -n \"\$1\" ] && [ -r /sys/fs/cgroup/\$1/cpu.pressure ] && awk '/^some/{split(\$3,b,\"=\"); print b[2]}' /sys/fs/cgroup/\$1/cpu.pressure || echo na)" 2>/dev/null; }
# idle_stats LINES: "avg60_max avg300_last busy_pct steal_pct hub_avg60_max" over the idle readings.
idle_stats() {
  printf '%s\n' "$1" | awk 'NF>=6 { n++; if ($2>m) m=$2; l=$3; if (n==1) {t0=$4; i0=$5; s0=$6} t1=$4; i1=$5; s1=$6; if ($7 ~ /^[0-9.]+$/) { hn++; if ($7+0>hm) hm=$7+0 } }
    END { if (n==0) { print "99 99 n/a n/a na"; exit } dt=t1-t0; busy="n/a"; st="n/a"; if (dt>0) { busy=sprintf("%.1f", 100*(dt-(i1-i0))/dt); st=sprintf("%.2f", 100*(s1-s0)/dt) } hub="na"; if (hn>0) hub=sprintf("%s", hm+0); printf "%s %s %s %s %s\n", m+0, l+0, busy, st, hub }'
}
# settle_wait: waits, bounded, until the pressure of an earlier run has fallen. It only waits: the start gate judges.
settle_wait() {
  local r a60 a300 t0
  t0=$SECONDS
  while :; do
    r=$(idle_read)
    read -r _ a60 a300 _ <<<"$r"
    say "  settle: avg60 ${a60:-99} avg300 ${a300:-99} (the start needs both under $PSI_START_MAX), waited $((SECONDS - t0)) s"
    awk -v a="${a60:-99}" -v b="${a300:-99}" -v m="$PSI_START_MAX" 'BEGIN{exit !(a<m && b<m)}' && break
    [ $((SECONDS - t0)) -ge "$SETTLE_MAX" ] && { say "  settle: the bound of ${SETTLE_MAX} s ran out"; break; }
    sleep "$SETTLE_STEP"
  done
}

# bigger A B: succeeds when the number A is greater than B; a reading that is no number counts as 0.
bigger() { awk -v a="${1:-0}" -v b="${2:-0}" 'BEGIN{exit !(a+0>b+0)}'; }
mib() { awk -v b="${1:-0}" 'BEGIN{ if (b + 0 > 0) printf "%d", b / 1048576; else print "not read" }'; }
secs() { awk -v u="${1:-0}" 'BEGIN{ printf "%.1f", u / 1000000 }'; }

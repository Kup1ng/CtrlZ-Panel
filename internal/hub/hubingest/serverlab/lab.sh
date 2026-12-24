#!/usr/bin/env bash
# lab.sh build | preflight | run ch1|ch2 [ROWS] | run read | cleanup
#
# The server run of the analytics budget (p5-analytics 11.6, T-292 and T-375) on the test panel, against a scratch ClickHouse that
# the test starts itself. The live stack is not touched. Two kinds of run:
#   run ch1|ch2  the hub's backlog drain: the load harness of hubingest (TestLoadHarnessSendsAGeneratedStream...) in backlog mode,
#                 the generator in a process of its own, so hub_rss_peak_mib is the hub's. It is an amended copy of the lab of
#                 Plan.md D132 and D137, which measured the hub with 1 core; here the hub has the 2 cores of the target and
#                 ClickHouse runs at 1 core (ch1) and then at 2 (ch2). The rate target is read from ch2, because the small profile
#                 gives ClickHouse no CPU limit.
#   run read      the reads and the nightly work over loaded tables (TestReadersOverLoadedTables with CTRLZ_READ_FULL=1, an account
#                 of 1,000,000 rows a day for 30 days): 50 Statistics and Activity Log pages at once, 100 and 200 live streams with
#                 ClickHouse's CPU, a janitor run with 1,000 purges, and the bytes a row of every table; ClickHouse at 2 cores.
#
# The night plan, at most 90 minutes in the window of D167 item 13 (the worst case of each step, from the bounds below):
#   build            on this machine, before the night
#   preflight        1 min    read only
#   run ch2          33 min   settle at most 7, the run at most 26 (RUN_MAX)
#   run read         52 min   settle at most 7, the run at most 45 (READ_MAX)
#   cleanup          1 min    every run already cleans after itself; this is for a night that was cut short
# ch1 is not in the night: D137 has its figure. A step that fails ends the night's use of that step only; the next one starts from
# the same checks. Everything it writes is a .txt file under LAB_OUT with a SHA256SUMS over them.
#
# From the environment:
#   LAB_LIB   required: the library of the server test kit (rx, chk, gate_begin, the host names behind panel, n1 and n2)
#   LAB_REPO  build: the Panel repository
#   LAB_REV   build: the commit to measure. Its source, its Compose file, its ClickHouse files and its small profile are used.
#   LAB_OUT   the evidence folder (default: ingest-lab in the library's log directory)
#   LAB_SUBNET, LAB_MIN_BACKLOG, LAB_SETTLE_MAX and the *_STEP pauses: defaults below
#
# What protects the panel. The start is refused unless the clocksource is kvm-clock, the live stack is healthy, nothing of an
# earlier lab is left and the Docker picture is the one preflight saw. With the test at 2 cores and ClickHouse at 2, the caps fill
# the panel's 4, so there is no room to keep free for the live stack; in its place both cgroups of the lab get a tenth of the live
# containers' CPU weight, read back before the load starts (the test waits for a gate file), and the live stack wins every
# contention. The watcher stops the run when the live hub's cgroup is short of CPU, a node answers the panel slowly or not at all,
# the advertised node moves, memory or disk runs short, or a live container turns unhealthy or restarts. The end removes the
# container with its volume, the network and the work directory, and compares the Docker picture and the firewall rules with the
# ones from before.
#
# Nothing on the panel is compiled and nothing is pulled: the test binary is built here and sent, and the ClickHouse image must
# be on the panel already. No command that ends a process or removes a thing carries a pattern of its own command line.

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [ -z "${LAB_LIB:-}" ] || [ ! -r "${LAB_LIB:-}" ]; then echo "LAB_FAIL:NO_LAB_LIB"; exit 2; fi
. "$LAB_LIB"
. "$HERE/panel.sh"

MODE="${1:-}"; SIDE="${2:-}"; ROWS="${3:-5000000}"
case "$MODE" in build|preflight|run|cleanup) ;; *) echo "LAB_FAIL:USAGE"; exit 2 ;; esac
gate_begin "LAB_${MODE^^}" 3
[ "$MODE" = preflight ] && RO=1

OUT_DIR="${LAB_OUT:-$LOGDIR/ingest-lab}"
BUILD="$STATE/ingest-lab"                         # the binary and the files of the commit, on this machine
BIN="$BUILD/hubingest.test"
W="$REMOTE_DIR/ingest-lab"; LABSRC="$W/src"       # the only directory written on the panel
CD=/opt/ctrlz/deploy/compose
CTR=ctrlz-ch-test                                 # the prefix of the scratch container's name (chlab_test.go)
NET=ctrlz-ch-test-net
SUBNET="${LAB_SUBNET:-10.213.99.0/24}"
HUB_CPUS=2                                        # 11.6: the hub on 2 cores
CH_CPUS_MAX=2
TEST_MEM_MB=900                                   # the test process holds the hub and the generator; the hub's container limit is 640 MiB
AVAIL_FLOOR=1200                                  # MemAvailable never goes under this
TARGET="${LAB_MIN_BACKLOG:-100000}"               # rows a second, 11.6
PSI_START_MAX=25; HUB_MARGIN=20; HUB_CAP=30; HUB_FAST_ABORT=60; SYS_PSI_CAP=85; LOAD_FLOOR=8; LOAD_MARGIN=4; STEAL_START_MAX=5
IDLE_N="${LAB_IDLE_N:-4}"; IDLE_STEP="${LAB_IDLE_STEP:-5}"
SETTLE_MAX="${LAB_SETTLE_MAX:-420}"; SETTLE_STEP="${LAB_SETTLE_STEP:-15}"
POLL_FAST="${LAB_POLL_FAST:-2}"; POLL_STEP="${LAB_POLL_STEP:-5}"
RUN_MAX=1560; READ_MAX=2700; LIMIT_MAX=240        # a whole ch run, a whole read run, and the limits read back (the test's gate waits 300 s)
STAMP=$(date -u +%Y%m%dT%H%M%SZ)

case "$REMOTE_DIR" in /?*) ;; *) fail_now BAD_REMOTE_DIR ;; esac
mkdir -p "$OUT_DIR" "$BUILD"

# seal: the gate's own log goes beside the run's files and SHA256SUMS is written over all of them. It is the first rollback added,
# so it runs last.
seal() {
  if [ -n "$LOGFILE" ] && [ -f "$LOGFILE" ]; then cp "$LOGFILE" "$OUT_DIR/gate-$MODE${SIDE:+-$SIDE}-$STAMP.txt"; fi
  ( cd "$OUT_DIR" && find . -type f -name '*.txt' | sed 's|^\./||' | sort | xargs -r sha256sum >SHA256SUMS )
}
rb_add seal
# keep FILE: a file of an earlier run is moved aside, never written over.
keep() { if [ -e "$1" ]; then mv "$1" "${1%.txt}.before-$STAMP.txt"; fi; }

small() { sed -n "s/^$1=//p" "$BUILD/compose/small.env" | tr -d '\r' | head -1; }
mb_of() { case "$1" in *g) echo $(( ${1%g} * 1024 )) ;; *m) echo "${1%m}" ;; *) echo 0 ;; esac; }
ch_image() { grep -o -E 'clickhouse/clickhouse-server:[^ "]*@sha256:[0-9a-f]{64}' "$BUILD/compose/docker-compose.yml" | head -1; }
built() { [ -s "$BIN" ] && [ -s "$BUILD/built.env" ] && [ -s "$BUILD/compose/small.env" ] && [ "$(sha_of "$BIN")" = "$(sed -n 's/^sha256=//p' "$BUILD/built.env")" ]; }
BASE="$BUILD/docker-baseline.txt"
docker_back() { [ -s "$BASE" ] && [ "$(dpic)" = "$(cat "$BASE")" ]; }

# lab_stop ends the test by its exact process name and the local ssh that carries it. lab_clean removes the scratch containers with
# their volumes, the network and the work directory. Each step is its own remote call.
lab_stop() {
  if [ -n "${RP:-}" ]; then kill "$RP" 2>/dev/null; fi
  rx panel "pkill -x hubingest.test; true" >/dev/null 2>&1
  local i
  for i in 1 2 3 4 5 6; do
    [ "$(rx panel "pgrep -x hubingest.test | wc -l" 2>/dev/null)" = 0 ] && return 0
    [ "$i" = 3 ] && rx panel "pkill -9 -x hubingest.test; true" >/dev/null 2>&1
    sleep 1
  done
  return 1
}
lab_clean() {
  local c
  for c in $(rx panel "docker ps -aq --filter name=$CTR" 2>/dev/null); do rx panel "docker rm -fv $c" >/dev/null 2>&1; done
  rx panel "docker network rm $NET" >/dev/null 2>&1
  rx panel "rm -rf $W" >/dev/null 2>&1
  return 0
}
lab_scrub() { lab_stop; lab_clean; }
nothing_left() {
  [ "$(rx panel "docker ps -a --filter name=$CTR -q | wc -l")" = 0 ] && [ "$(rx panel "docker network ls -q --filter name=$NET | wc -l")" = 0 ] &&
    [ "$(rx panel "test -e $W && echo y || echo n")" = n ] && [ "$(rx panel "pgrep -x hubingest.test | wc -l")" = 0 ]
}
lab_back() { nothing_left && docker_back; }

# within VALUE MAX: VALUE is a number and at most MAX.
within() { awk -v v="${1:-x}" -v m="$2" 'BEGIN{exit !(v ~ /^[0-9.]+$/ && v + 0 <= m + 0)}'; }

# judge_drain: the LOAD line of a backlog run.
judge_drain() {
  LL=$(grep ' LOAD rows=' "$OUT" | tail -1); SL=$(grep ' STAGES stream=logs ' "$OUT" | tail -1); LRPS=$(kv "$LL" rows_per_s)
  chk "the LOAD line is there, of a backlog of $ROWS rows" eq "$(kv "$LL" mode) $(kv "$LL" rows)" "backlog $ROWS"
  chk "the LOAD line holds a rows_per_s number (got ${LRPS:-none})" num "${LRPS:-x}"
  chk "the counter and category rows were sent and stored" gt "$(kv "$LL" counter_rows)" 0
  chk "the writer made pieces ahead: the run measured the overlapped drain" gt "$(kv "$SL" ahead)" 0
  chk "the generator ran apart from the hub, so hub_rss_peak_mib is the hub's" eq "$(kv "$LL" split)" true
  chk "the hub's peak resident memory was read ($(kv "$LL" hub_rss_peak_mib) MiB)" gt "$(kv "$LL" hub_rss_peak_mib)" 0
  if [ "$SIDE" = ch2 ]; then
    chk "RATE_BELOW_TARGET if not: backlog drain ${LRPS:-0} >= $TARGET rows/s (hub $HUB_CPUS cores, ClickHouse $CH_CPUS, both at a low CPU weight)" ge "${LRPS:-0}" "$TARGET"
  else
    note "ch1 rate (not judged, the target is read from ch2): ${LRPS:-none} rows/s"
  fi
  note "LOAD: $(printf '%s' "$LL" | cut -c1-600)"
  grep ' STAGES stream=' "$OUT" | while read -r line; do note "$(printf '%s' "$line" | cut -c1-600)"; done
}

# pages_ok LINE MAX_MS: 50 pages, no request refused or failed, p95 within the target.
pages_ok() { [ "$(kv "$1" pages)" = 50 ] && [ "$(kv "$1" errors)" = 0 ] && within "$(kv "$1" p95_ms)" "$2"; }
# streams_ok LINE: what the streams add to ClickHouse, over the inserts alone, is at most 15 percent of one core. A stream whose
# polls are refused costs nothing, so more than a tenth of them refused is no measure.
streams_ok() {
  awk -v with="$(kv "$1" ch_cpu_percent)" -v without="$(kv "$1" ch_idle_percent)" -v polls="$(kv "$1" polls)" -v skipped="$(kv "$1" skipped)" \
    'BEGIN{n = "^[0-9.]+$"; exit !(with ~ n && without ~ n && polls ~ n && skipped ~ n && polls > 0 && skipped * 10 <= polls && with - without <= 15)}'
}

# judge_read: the LOAD lines of the reads against the targets of 11.6. log_newest and the 200 streams have no target of their own
# (200 is past the api's limit of 100 live streams), and the janitor's has none in time: they are recorded.
judge_read() {
  local want kind span max line
  for want in statistics:24h:1000 statistics:7d:1000 statistics:30d:2000 statistics:12mo:3000 log_substring:7d:2000 log_rare:7d:2000; do
    IFS=: read -r kind span max <<<"$want"
    line=$(grep -F " LOAD pages kind=$kind range=$span " "$OUT" | tail -1)
    chk "$kind $span: 50 pages at once, none failed (errors=$(kv "$line" errors)), p95 $(kv "$line" p95_ms) ms <= $max" pages_ok "$line" "$max"
  done
  line=$(grep -F ' LOAD streams n=100 ' "$OUT" | tail -1)
  chk "100 streams add at most 15 percent of one ClickHouse core (with them $(kv "$line" ch_cpu_percent), the inserts alone $(kv "$line" ch_idle_percent), polls $(kv "$line" polls), refused $(kv "$line" skipped))" streams_ok "$line"
  chk "the janitor ran 1,000 purges" eq "$(kv "$(grep -F ' LOAD janitor ' "$OUT" | tail -1)" purges)" 1000
  grep ' LOAD ' "$OUT" | while read -r line; do note "$(printf '%s' "$line" | cut -c1-600)"; done
}

case "$MODE" in
build)
  [ -n "${LAB_REPO:-}" ] && [ -n "${LAB_REV:-}" ] || fail_now NO_LAB_REPO_OR_REV
  REV=$(git -C "$LAB_REPO" rev-parse --verify --quiet "$LAB_REV^{commit}")
  chk "the commit to measure exists in the repository" re "${REV:-none}" '^[0-9a-f]{40}$'
  [ "$FAILS" = 0 ] || { verdict; exit 1; }
  rm -f "$BIN" "$BUILD/built.env"; rm -rf "$BUILD/src" "$BUILD/compose"
  mkdir -p "$BUILD/src" "$BUILD/compose/clickhouse"
  SRC="$BUILD/src"; rb_add rm -rf "$SRC"
  ( set -o pipefail; git -C "$LAB_REPO" archive "$REV" | tar -x -C "$SRC" ) || fail_now ARCHIVE_FAILED
  GOV=$(awk '$1=="go" {print $2; exit}' "$SRC/go.mod")
  chk "go.mod of the commit names its Go version" re "${GOV:-none}" '^[0-9]+\.[0-9]+\.[0-9]+$'
  [ "$FAILS" = 0 ] || { verdict; exit 1; }
  # The test finds the Compose and ClickHouse files through its own source path, and docker reads a relative path as the name of a
  # volume. So the one package that holds the test is compiled with its path rewritten onto the work directory of the panel.
  if SRCW=$(cd "$SRC" && pwd -W 2>/dev/null); then SRCW=${SRCW//\//\\}; else SRCW=$(cd "$SRC" && pwd); fi
  ( cd "$SRC" && GOPROXY=off GOFLAGS=-mod=mod GOTOOLCHAIN=go$GOV GOMAXPROCS=4 CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go test -p 4 -c -trimpath -gcflags="github.com/Kup1ng/CtrlZ-Panel/internal/hub/hubingest=-trimpath \"$SRCW=>$LABSRC\"" -o "$BIN" ./internal/hub/hubingest ) >"$BUILD/build.log" 2>&1
  chk "the test binary was built offline" test -s "$BIN"
  chk "it is a linux executable" re "$(head -c 20 "$BIN" 2>/dev/null | od -An -tx1 | tr -d ' \n')" '^7f454c46'
  chk "the binary records the absolute source path on the panel" ge "$(grep -a -c -F "$LABSRC/internal/hub/hubingest/chlab_test.go" "$BIN")" 1
  chk "no local build directory is in the binary" eq "$(grep -a -c -F "$SRCW" "$BIN")" 0
  cp "$SRC/deploy/compose/docker-compose.yml" "$BUILD/compose/"
  cp "$SRC/deploy/compose/clickhouse/ctrlz.xml" "$SRC/deploy/compose/clickhouse/users.xml" "$BUILD/compose/clickhouse/"
  cp "$SRC/deploy/compose/profiles/small.env" "$BUILD/compose/"
  chk "the Compose file of the commit names a pinned ClickHouse image" re "$(ch_image)" '@sha256:[0-9a-f]{64}$'
  printf '%s=%s\n' rev "$REV" sha256 "$(sha_of "$BIN" 2>/dev/null)" >"$BUILD/built.env"
  # Hashes are shortened: the library takes a word of 40 characters for a token and hides it.
  SUM=$(sha_of "$BIN" 2>/dev/null)
  note "commit ${REV:0:12}, go $GOV, binary sha256 ${SUM:0:16}" ;;
preflight)
  chk "the build is here and whole (run build first)" built
  [ "$FAILS" = 0 ] || { verdict; exit 1; }
  CHM=$(small MEM_CLICKHOUSE); NEED=$(( TEST_MEM_MB + $(mb_of "$CHM") + AVAIL_FLOOR ))
  CLK=$(clocksource)
  chk "the panel's clocksource is kvm-clock (got $CLK)" eq "$CLK" kvm-clock
  chk "the live containers are running and healthy" eq "$(live_unhealthy)" 0
  chk "docker compose lists 11 containers" eq "$(rx panel "cd $CD && docker compose -p ctrlz ps -q | wc -l")" 11
  chk "the ClickHouse image of the commit is on the panel (the lab pulls nothing)" re "$(rx panel "docker image inspect --format '{{.Id}}' $(ch_image)" 2>/dev/null)" '^sha256:'
  chk "root disk has at least 8 GB free" ge "$(disk_free_g)" 8
  chk "MemAvailable covers the test, the scratch ClickHouse and the floor ($NEED MB)" ge "$(memavail)" "$NEED"
  chk "the panel has the cores of the test and of ClickHouse" ge "$(rx panel nproc | tr -dc 0-9)" $(( HUB_CPUS + CH_CPUS_MAX ))
  chk "nothing of an earlier lab is left" nothing_left
  chk "no route uses the lab's subnet $SUBNET" eq "$(rx panel "ip -4 route show | grep -c -F '${SUBNET%.*}.'; true")" 0
  chk "the firewall rules can be read" ge "$(nft_rules)" 1
  CUR=$(dpic)
  chk "the Docker picture was read" re "$CUR" '^images=[0-9]+ volumes=[0-9a-f]{12} networks=[0-9a-f]{12} containers=[0-9]+ lab=0$'
  if [ "$FAILS" = 0 ]; then printf '%s\n' "$CUR" >"$BASE"; printf '%s\n' "$CUR" >"$OUT_DIR/docker-baseline-$STAMP.txt"; fi
  note "docker picture: $CUR; ClickHouse memory of the small profile: $CHM; target of run ch2: backlog drain >= $TARGET rows/s" ;;
run)
  case "$SIDE" in ch1) CH_CPUS=1 ;; ch2|read) CH_CPUS=$CH_CPUS_MAX ;; *) fail_now BAD_SIDE ;; esac
  # What one side starts: its environment, its test, the test's own time limit and the one the panel holds it to, and its files.
  if [ "$SIDE" = read ]; then
    TAG=read; WHAT="the reads of 11.6"; SIDE_MAX=$READ_MAX
    LOAD_ENV="CTRLZ_READ_FULL=1"; TEST_RUN='^TestReadersOverLoadedTables$'; TEST_TIMEOUT=42m; HARD=2580
  else
    [[ "$ROWS" =~ ^[0-9]+$ ]] && [ "$ROWS" -ge 200000 ] && [ "$ROWS" -le 20000000 ] || fail_now BAD_ROWS
    TAG="$SIDE-$ROWS"; WHAT="$ROWS rows"; SIDE_MAX=$RUN_MAX
    LOAD_ENV="CTRLZ_LOAD_ROWS=$ROWS CTRLZ_LOAD_TENANTS=20 CTRLZ_LOAD_NODES=2 CTRLZ_LOAD_NAMES=200000 CTRLZ_LOAD_BACKLOG=1 CTRLZ_LOAD_SPLIT=1"
    TEST_RUN='^TestLoadHarnessSendsAGeneratedStreamThroughTheHub'; TEST_TIMEOUT=24m; HARD=1500
  fi
  built || fail_now NO_BUILD
  [ -s "$BASE" ] || fail_now NO_PREFLIGHT
  CHM=$(small MEM_CLICKHOUSE); GML=$(small GOMEMLIMIT_HUB); CHB=$(( $(mb_of "$CHM") * 1048576 ))
  CH_WORDS=$(grep -E '^CH_[A-Z_]+=[0-9]+[[:space:]]*$' "$BUILD/compose/small.env" | tr -d '\r' | tr '\n' ' ')
  chk "the small profile gives ClickHouse's memory, its CH_ numbers and the hub's GOMEMLIMIT" re "$CHM/$GML/$(printf '%s' "$CH_WORDS" | wc -w | tr -d ' ')" '^[0-9]+[mg]/[0-9]+(MiB|GiB)/([89]|[1-9][0-9]+)$'
  [ "$FAILS" = 0 ] || { verdict; exit 1; }
  NEED=$(( TEST_MEM_MB + $(mb_of "$CHM") + AVAIL_FLOOR ))
  zone_detect || fail_now NO_ZONE
  LIVE_IDS=$(live_ids); GD=$(guard_dirs)
  CGHUB=$(cg_of ctrlz-hub-1 "$GD"); CGWORKER=$(cg_of ctrlz-worker-1 "$GD"); CGCHLIVE=$(cg_of ctrlz-clickhouse-1 "$GD"); CGPG=$(cg_of ctrlz-postgres-1 "$GD"); CGCH=""
  settle_wait
  IDLE_LINES=""
  for ((i = 0; i < IDLE_N; i++)); do IDLE_LINES="$IDLE_LINES$(idle_read)"$'\n'; [ "$i" -lt $((IDLE_N - 1)) ] && sleep "$IDLE_STEP"; done
  read -r IDLE60 IDLE300 IDLEBUSY IDLESTEAL HUBIDLE <<<"$(idle_stats "$IDLE_LINES")"
  CLK=$(clocksource); MA=$(memavail); S1=$(srv n1); S2=$(srv n2); L0=$(load1_of)
  HUB_CEIL=$(awk -v i="${HUBIDLE/na/0}" -v m="$HUB_MARGIN" -v c="$HUB_CAP" 'BEGIN{x=i+m; if (x>c) x=c; printf "%.1f", x}')
  LOAD_ABORT=$(awk -v l="${L0:-0}" -v f="$LOAD_FLOOR" -v m="$LOAD_MARGIN" 'BEGIN{x=l+m; if (x<f) x=f; print x}')
  LIVE0=$(live_view); LIVE_R0=$(live_restarts "$LIVE0")
  read -r LIVE_WEIGHT LIVE_WEIGHED <<<"$(live_weight)"
  LAB_WEIGHT=$(( LIVE_WEIGHT / 10 )); [ "$LAB_WEIGHT" -ge 1 ] || LAB_WEIGHT=1
  NPROC=$(rx panel nproc | tr -dc 0-9); NFT0=$(nft_hash)
  note "idle of the panel before the start: system pressure avg60 $IDLE60, avg300 $IDLE300, CPU busy $IDLEBUSY percent of $NPROC cores, steal $IDLESTEAL percent, hub cgroup avg60 $HUBIDLE, load1 ${L0:-none}; ceilings: hub cgroup avg60 $HUB_CEIL, avg10 $HUB_FAST_ABORT, system avg60 $SYS_PSI_CAP, load1 $LOAD_ABORT; live CPU weight $LIVE_WEIGHT, lab CPU weight $LAB_WEIGHT"
  chk "the panel's clocksource is kvm-clock (got $CLK)" eq "$CLK" kvm-clock
  chk "the hub container's cgroup pressure was read: the CPU guard is not blind" bash -c "[[ '$HUBIDLE' =~ ^[0-9.]+\$ ]] && [ -n '$CGHUB' ]"
  chk "both nodes' serving files are readable and one is advertised (n1=$S1 n2=$S2)" re "$S1$S2" '^(01|10)$'
  chk "the panel's CPU pressure is below $PSI_START_MAX percent over 60 s and 300 s" bash -c "awk -v a='$IDLE60' -v b='$IDLE300' -v m='$PSI_START_MAX' 'BEGIN{exit !(a<m && b<m)}'"
  chk "the steal share of the idle readings is at most $STEAL_START_MAX percent (got $IDLESTEAL)" bash -c "[[ '$IDLESTEAL' =~ ^[0-9.]+\$ ]] && awk -v s='$IDLESTEAL' -v m='$STEAL_START_MAX' 'BEGIN{exit !(s <= m)}'"
  chk "both nodes answer over TCP from the panel within 1000 ms" bash -c "[ '$(probe_ms n1)' -le 1000 ] && [ '$(probe_ms n2)' -le 1000 ]"
  chk "the 11 live containers are running, healthy and not OOM-killed" bash -c "[ '$(printf '%s\n' "$LIVE0" | grep -c .)' = 11 ] && [ '$(live_bad "$LIVE0")' = 0 ]"
  chk "the CPU weight of every live container was read" eq "$LIVE_WEIGHED" 11
  chk "the lab's caps, $HUB_CPUS cores for the test and $CH_CPUS for ClickHouse, do not pass the panel's $NPROC" ge "${NPROC:-0}" $(( HUB_CPUS + CH_CPUS ))
  chk "nothing of an earlier lab is left" nothing_left
  chk "the Docker picture is the one preflight saw" docker_back
  chk "the firewall rules were read" re "$NFT0" '^[0-9a-f]{64}$'
  chk "no route uses the lab's subnet $SUBNET" eq "$(rx panel "ip -4 route show | grep -c -F '${SUBNET%.*}.'; true")" 0
  chk "the ClickHouse image of the commit is on the panel (the lab pulls nothing)" re "$(rx panel "docker image inspect --format '{{.Id}}' $(ch_image)" 2>/dev/null)" '^sha256:'
  chk "root disk has at least 8 GB free" ge "$(disk_free_g)" 8
  chk "MemAvailable $MA MB covers both claims and the floor (needs $NEED)" ge "$MA" "$NEED"
  [ "$FAILS" = 0 ] || { verdict; exit 1; }

  RB_VERIFY=lab_back; rb_add lab_scrub
  D="$LABSRC/deploy/compose"   # three levels above the test's recorded source path
  rx panel "mkdir -p $W/tmp $D/clickhouse" >/dev/null 2>&1
  "${SCP_BIN:-scp}" -q -o BatchMode=yes "$BIN" "$(alias_of panel):$W/hubingest.test" || fail_now SCP_FAILED
  "${SCP_BIN:-scp}" -q -o BatchMode=yes "$BUILD/compose/docker-compose.yml" "$(alias_of panel):$D/" || fail_now SCP_FAILED
  "${SCP_BIN:-scp}" -q -o BatchMode=yes "$BUILD/compose/clickhouse/ctrlz.xml" "$BUILD/compose/clickhouse/users.xml" "$(alias_of panel):$D/clickhouse/" || fail_now SCP_FAILED
  chk "the sent binary has the local hash" eq "$(rx panel "sha256sum $W/hubingest.test | cut -d' ' -f1")" "$(sha_of "$BIN")"
  # The network of the scratch server: its own bridge with no way out to the internet. The test reaches it through the loopback
  # port it publishes. chlab_test.go (labNoMasquerade) proves on CI that this works.
  rx panel "docker network create --subnet $SUBNET -o com.docker.network.bridge.enable_ip_masquerade=false $NET" >/dev/null 2>&1
  chk "the scratch network exists" eq "$(rx panel "docker network ls -q --filter name=$NET | wc -l")" 1
  [ "$FAILS" = 0 ] || { verdict; exit 1; }

  START="cd $W && chmod 755 hubingest.test && env TMPDIR=$W/tmp $LOAD_ENV CTRLZ_CH_LAB_NETWORK=$NET CTRLZ_CH_LAB_GATE=$W/go $CH_WORDS GOMAXPROCS=$HUB_CPUS GOMEMLIMIT=$GML timeout $HARD systemd-run --scope -q -p MemoryMax=${TEST_MEM_MB}M -p CPUQuota=$((HUB_CPUS * 100))% -p CPUWeight=$LAB_WEIGHT ./hubingest.test -test.run '$TEST_RUN' -test.v -test.timeout $TEST_TIMEOUT"
  OUT="$OUT_DIR/run-$TAG.txt"; POLLF="$OUT_DIR/poll-$TAG.txt"; RAW="$BUILD/run.raw"
  keep "$OUT"; keep "$POLLF"
  echo "# t_s load1 mem_avail_mb sys_avg10 sys_avg60 hub_avg10 hub_avg60 probe_n1_ms probe_n2_ms ch_usage_usec ch_peak_bytes test_usage_usec test_peak_bytes (one line per poll of $SIDE, $WHAT; probe = plain TCP A query, 9999 = no answer, na = not read)" >"$POLLF"
  note "$SIDE, $WHAT: test scope CPUQuota $((HUB_CPUS * 100)) percent, GOMAXPROCS $HUB_CPUS, GOMEMLIMIT $GML, MemoryMax ${TEST_MEM_MB}M; scratch ClickHouse $CH_CPUS CPUs and $CHM; both at CPU weight $LAB_WEIGHT; commit $(sed -n 's/^rev=//p' "$BUILD/built.env" | cut -c1-12)"
  # The ssh itself is the background job, so killing $RP ends the session.
  "$SSH_BIN" -o BatchMode=yes -o ConnectTimeout=8 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 "$(alias_of panel)" "$START" >"$RAW" 2>&1 &
  RP=$!; t0=$SECONDS; abort=""; limited=0; SLOW1=0; SLOW2=0; HUBBLIND=0
  POLLS=0; LOAD_MAX=0; P10_MAX=0; P60_MAX=0; H10_MAX=0; H60_MAX=0; W60_MAX=0; C60_MAX=0; G60_MAX=0; PROBE_MAX=0
  CH_USAGE=0; CH_PEAK=0; TS_USAGE=0; TS_PEAK=0

  # limit_scratch ID: the limits of the scratch ClickHouse and of the test, set where they are not the unit's own, and every one
  # read back. The load waits for the gate, which opens only after this succeeded.
  limit_scratch() {
    local id shares dir weight n
    id=$1
    shares=$(( 2 + (LAB_WEIGHT - 1) * 262142 / 9999 ))
    rx panel "docker update --memory $CHM --memory-swap $CHM --cpus $CH_CPUS --cpu-shares $shares $id" >/dev/null 2>&1 || return 1
    dir=$(cg_of_id "$id"); [ -n "$dir" ] || return 1
    # Container runtimes turn shares into a weight by different formulas, so the weight is read and the shares halved until it fits.
    for n in 1 2 3 4 5 6 7 8 9; do
      weight=$(rx panel "cat /sys/fs/cgroup/$dir/cpu.weight" 2>/dev/null)
      [[ "$weight" =~ ^[0-9]+$ ]] || return 1
      [ "$weight" -le "$LAB_WEIGHT" ] && break
      [ "$shares" -gt 2 ] || return 1
      shares=$(( shares / 2 )); [ "$shares" -ge 2 ] || shares=2
      rx panel "docker update --cpu-shares $shares $id" >/dev/null 2>&1 || return 1
    done
    [ "$weight" -le "$LAB_WEIGHT" ] || return 1
    [ "$(rx panel "docker inspect --format '{{.HostConfig.Memory}} {{.HostConfig.NanoCpus}}' $id")" = "$CHB $((CH_CPUS * 1000000000))" ] || return 1
    [ "$(rx panel "docker inspect --format '{{range \$k, \$v := .NetworkSettings.Networks}}{{\$k}} {{end}}' $id" | tr -d ' ')" = "$NET" ] || return 1
    weight=$(scope_read cpu.weight); [[ "$weight" =~ ^[0-9]+$ ]] && [ "$weight" -le "$LAB_WEIGHT" ] || return 1
    [ "$(scope_read cpu.max | awk '$2 > 0 {printf "%d", $1 / $2}')" = "$HUB_CPUS" ] || return 1
    CGCH=$dir
    note "limits read back: scratch ClickHouse $CHM, $CH_CPUS CPUs, network $NET; CPU weight of both cgroups at most $LAB_WEIGHT; test scope $HUB_CPUS cores"
  }

  while kill -0 $RP 2>/dev/null; do
    if [ "$limited" = 0 ]; then
      sleep "$POLL_FAST"
      id=$(scratch_id)
      if [ -n "$id" ] && limit_scratch "$id"; then
        limited=1
        rx panel "touch $W/go" >/dev/null 2>&1
      elif [ $((SECONDS - t0)) -gt "$LIMIT_MAX" ]; then
        abort="the lab's limits could not be read back in $LIMIT_MAX s"
      fi
    else
      sleep "$POLL_STEP"
    fi
    r=$(lab_snap)
    read -r load mem p10 p60 free h10 h60 _ w60 _ c60 _ g60 chu chpk tsu tspk <<<"$r"
    POLLS=$((POLLS + 1)); T=$((SECONDS - t0))
    bigger "$load" "$LOAD_MAX" && LOAD_MAX=$load; bigger "$p10" "$P10_MAX" && P10_MAX=$p10; bigger "$p60" "$P60_MAX" && P60_MAX=$p60
    bigger "$h10" "$H10_MAX" && H10_MAX=$h10; bigger "$h60" "$H60_MAX" && H60_MAX=$h60; bigger "$w60" "$W60_MAX" && W60_MAX=$w60
    bigger "$c60" "$C60_MAX" && C60_MAX=$c60; bigger "$g60" "$G60_MAX" && G60_MAX=$g60
    # Cumulative and peak figures: the largest reading is the latest; the cgroups are gone when the run ends.
    bigger "$chu" "$CH_USAGE" && CH_USAGE=$chu; bigger "$chpk" "$CH_PEAK" && CH_PEAK=$chpk
    bigger "$tsu" "$TS_USAGE" && TS_USAGE=$tsu; bigger "$tspk" "$TS_PEAK" && TS_PEAK=$tspk
    bigger "$load" "$LOAD_ABORT" && abort="load1 $load (ceiling $LOAD_ABORT)"
    bigger "$p60" "$SYS_PSI_CAP" && abort="system-wide cpu pressure avg60 $p60 (cap $SYS_PSI_CAP)"
    if [ "${h60:-na}" = na ]; then HUBBLIND=$((HUBBLIND + 1)); else HUBBLIND=0; fi
    [ "$HUBBLIND" -ge 2 ] && abort="the hub's cgroup pressure could not be read on two polls in a row"
    bigger "$h60" "$HUB_CEIL" && abort="the hub's cpu pressure avg60 $h60 (ceiling $HUB_CEIL)"
    bigger "$h10" "$HUB_FAST_ABORT" && abort="the hub's cpu pressure avg10 $h10 (ceiling $HUB_FAST_ABORT)"
    [ "${mem:-0}" -lt "$AVAIL_FLOOR" ] && abort="MemAvailable ${mem:-unread}"
    [ "${free:-0}" -lt 6 ] && abort="disk free ${free:-unread}G"
    m1=na; m2=na
    if [ -z "$abort" ]; then
      n1s=$(srv n1); n2s=$(srv n2)
      { [ "$n1s" != "$S1" ] || [ "$n2s" != "$S2" ]; } && abort="the advertised node moved (n1=$n1s n2=$n2s, was $S1 $S2)"
      m1=$(probe_ms n1); m2=$(probe_ms n2)
      bigger "$m1" "$PROBE_MAX" && PROBE_MAX=$m1; bigger "$m2" "$PROBE_MAX" && PROBE_MAX=$m2
      # One slow answer is noise, two polls in a row are not.
      if [ "$m1" -gt 1000 ]; then SLOW1=$((SLOW1 + 1)); else SLOW1=0; fi
      if [ "$m2" -gt 1000 ]; then SLOW2=$((SLOW2 + 1)); else SLOW2=0; fi
      { [ "$SLOW1" -ge 2 ] || [ "$SLOW2" -ge 2 ]; } && abort="a node answers over TCP from the panel in more than 1000 ms or not at all"
    fi
    echo "$T $load $mem $p10 $p60 $h10 $h60 $m1 $m2 $chu $chpk $tsu $tspk" >>"$POLLF"
    LV=$(live_view)
    if [ -z "$LV" ]; then abort="the live containers could not be read"
    else
      [ "$(live_bad "$LV")" != 0 ] && abort="a live container is not healthy"
      [ "$(live_restarts "$LV")" != "$LIVE_R0" ] && abort="a live container restarted"
    fi
    [ "$T" -gt "$SIDE_MAX" ] && abort="the run passed $SIDE_MAX s"
    if [ -n "$abort" ]; then say "  ABORT $abort"; lab_stop; lab_clean; break; fi
  done
  wait $RP 2>/dev/null
  redact_file "$RAW" "$OUT"

  chk "no ceiling was crossed (${abort:-none})" eq "$abort" ""
  chk "both nodes are advertised as at the start" eq "$(srv n1)$(srv n2)" "$S1$S2"
  chk "the limits of the lab were read back before the load" eq "$limited" 1
  chk "the test passed (a --- PASS line, a final PASS, no --- FAIL)" eq "$(grep -c -E '^--- PASS: ' "$OUT")/$(grep -c -E '^--- FAIL' "$OUT")/$(grep -c -x PASS "$OUT")" 1/0/1
  if [ "$SIDE" = read ]; then judge_read; else judge_drain; fi
  grep ' PARTS ' "$OUT" | while read -r line; do note "$(printf '%s' "$line" | cut -c1-600)"; done
  note "RESOURCES (last readings, so lower bounds): scratch ClickHouse memory.peak $(mib "$CH_PEAK") MiB of $(mb_of "$CHM"), cpu $(secs "$CH_USAGE") s; test scope memory.peak $(mib "$TS_PEAK") MiB of $TEST_MEM_MB, cpu $(secs "$TS_USAGE") s"
  note "PEAKS over $POLLS polls: load1 $LOAD_MAX, system avg10 $P10_MAX avg60 $P60_MAX, hub cgroup avg10 $H10_MAX avg60 $H60_MAX, worker avg60 $W60_MAX, live ClickHouse avg60 $C60_MAX, Postgres avg60 $G60_MAX, largest probe_ms $PROBE_MAX"

  lab_scrub
  chk "nothing of the lab is left" nothing_left
  chk "the Docker picture is as before" docker_back
  chk "the firewall rules are as before (if not, run the firewall gate of D98 before anything else)" eq "$(nft_hash)" "$NFT0"
  chk "the live stack is healthy after the run" eq "$(live_unhealthy)" 0
  LVE=$(live_view); chk "no live container restarted or was OOM-killed" bash -c "[ '$(live_restarts "$LVE")' = '$LIVE_R0' ] && [ '$(live_bad "$LVE")' = 0 ]" ;;
cleanup)
  lab_scrub
  chk "nothing of the lab is left" nothing_left
  if [ -s "$BASE" ]; then chk "the Docker picture is the one preflight saw" docker_back; else chk "a baseline exists" test -s "$BASE"; fi
  chk "the live stack is healthy" eq "$(live_unhealthy)" 0 ;;
esac
finish

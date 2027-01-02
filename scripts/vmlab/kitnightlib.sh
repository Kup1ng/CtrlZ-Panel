#!/usr/bin/env bash
# What the scenarios of the bundle 7 night kit share (steps-kitnight.sh, steps-kitnightbad.sh, steps-kitnightback.sh; branch
# tmp-kitnight, never merged). A driver that had only ever run against stand-ins once took a node that passed every gate back:
# these scenarios run the kit's own driver, baseline step and way back on real machines.
# internal/vmlab/kitnight_judge_test.go judges; this file only writes down. Each case's evidence is under adopt/CASE.
#
# The machines: the old panel (the owner's commit, laid out by hand) and two nodes on node bundle 5, as `nodesfirst` makes
# them. Node2 is then brought into the state the live one is in: bundle 6 completed and taken back by the bundle 6 kit's own
# rollback-real.sh (kitback/). The bundle 7 kit is the copy under kitnight/, filled with this lab's values and pinned by the
# kit's own pins script; kn_check_copy holds it to the kit in every line but the ones kitnight/kit-diff.md names.
#
# STAND-INS, everything that is not what the night runs on:
#  - keys: the lab's root (version 1, then the rotation to 2) signs the bundles, not ours;
#  - bundles: 5, 6 and 7 are built here from public snapshots with the ctrlz_lab tag, 6 and 7 with the eight packages the live
#    bundle 5 carries, taken from the lab's inputs (today's versions, not the ones the live nodes hold); bundle 7 is held by its
#    tree, not by its commit, to the one the copy names (NODE_TREE in kitnight/kit-diff.md);
#  - addresses, names and hashes: the lab's, filled into the placeholders of the copy; the node memory the first baseline asks
#    for is lowered to what a 1.5 GiB lab node has;
#  - ssh: wrappers named ssh and scp, first on the PATH of the kit alone, point its aliases at the lab's machines, as root;
#  - the clock: `date -u +%H%M` on the panel, and that command alone, answers a time just inside the kit's window plus the time
#    since the night began; every other time on every machine is real;
#  - the orchestrator's machine: the runner's Linux bash, not Git Bash on Windows;
#  - the internet: the lab's authority, which here also signs example.com, ietf.org and dnssec-failed.org with keys of its
#    own; each node holds their DS in place of the root's (a wrong one for dnssec-failed.org);
#  - two global IPv6 addresses: 2001:db8:77::x on the loopback of the panel and of each node, for the baseline's peer check;
#  - root version 2: installed by this tree's ctrlz-host, not by the upgrade scripts that installed it on the live panel;
#  - the readings of the previous baseline step (srvtest-b7/state): made here, by the kit's own scripts, right after node2's
#    way back; the markers of an Xray install kept on each node are written by hand;
#  - node2's history: rollback-real.sh runs the bundle 6 kit's node scripts, not its driver, so the driver's own files of that
#    night are not in /root/stage; node1 keeps one earlier bundle (the live node1 keeps two);
#  - never exercised here, and covered by the kit's stand-in runs alone: ssh is never cut, so no lost call of the collect or
#    soak phase; the driver never dies after an upgrade, so the nodes' own rollback timers never act for it; and node2's couple
#    timer never ends by itself. The one real fault is a killed ctrlz-dns, found right after the upgrade: the reads the kit
#    makes after its soak (the journal from the upgrade, unbound_down from the start of the soak, the firewall guard, the units,
#    the free query) run on these machines only in a good night, where the judge wants them clean, and never find a fault.
# shellcheck disable=SC2034

# The recorders, the prober's plan, the features and the Xray step of `nodesfirst`.
. "$(dirname "${BASH_SOURCE[0]}")/steps-nodesfirst.sh"
. "$(dirname "${BASH_SOURCE[0]}")/faultlib.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptnodes.sh"
. "$(dirname "${BASH_SOURCE[0]}")/adoptlib.sh"

# The public snapshot of the Node commit of bundle 6 (fe66b1e), which node2 took and gave back.
KN_OLD6_REF=${VMLAB_KN_BUNDLE6_REF:-0067e92251a07d426affc8a0372b9635c9d1c448}
# The names the lab's authority signs. dnssec-failed.org gets a wrong anchor on the nodes, so that a bogus answer is bogus by
# validation and not by absence.
KN_SIGNED=example.com,ietf.org,dnssec-failed.org
# The packages of the live bundle 5, by name: the kit's own checks count the 35 files a bundle with these has.
KN_DEBS="chrony dns-root-data libevent-2.1-7t64 libevent-core-2.1-7t64 libhiredis1.1.0 tzdata tzdata-legacy unbound"

# The kit asks for bundle 5 by number.
ADOPT_NODE_VERSION=5
ADOPT_MORE_BUNDLES=kn_bundles

KN_W=$WORK/kitnight
KN_K=$KN_W/bundle7

# kn_tree DIR: the tree of a Node checkout without what a public snapshot leaves out or lays over, as one hash. The copy's
# maker computes the same from the Node commit of the night; a snapshot has another commit hash and the same hash here.
kn_tree() {
  git -C "$1" -c core.quotepath=off ls-tree -r --full-tree HEAD |
    grep -v -i -P '\t(\.github(/|$)|([^\t]*/)?(\.claude|\.mcp\.json|CLAUDE\.md|CLAUDE\.local\.md|AGENTS\.md)(/|$))' |
    sha256sum | cut -c1-64
}
kn_tree_want() { sed -n 's/^NODE_TREE //p' "$HERE/kitnight/kit-diff.md"; }

# ---- the bundles -------------------------------------------------------------------------------------------------------------
kn_checkout() { # REF DIR
  rm -rf "$2"
  mkdir -p "$2"
  git -C "$2" init -q
  git -C "$2" fetch -q --depth 1 "$ADOPT_NODE_REPO" "$1"
  git -C "$2" checkout -q FETCH_HEAD
  [ "$(git -C "$2" rev-parse HEAD)" = "$1" ] || { log "the Node checkout is not at $1"; return 1; }
}
# kn_bundles: bundle 6 as prebuilt/node-night and bundle 7 as prebuilt/node-kit7, which adopt_release_build signs. Bundle 7 is
# the Node commit of this run with the tools of the lab's inputs; bundle 6 is built from its snapshot as adopt_node_bundle
# builds bundle 5. The runner has the internet; the machines have none.
kn_bundles() {
  local in=${VMLAB_INPUTS:-$REL/inputs} debs=$WORK/kn-debs src6=$WORK/kn-node6 bin6=$WORK/kn-node6-bin src7=$WORK/kn-node7
  local p f commit img t
  rm -rf "$debs" "$bin6"
  mkdir -p "$debs" "$bin6" "$in/prebuilt"
  for p in $KN_DEBS; do
    f=("$in/gather/node-debs/${p}_"*.deb)
    [ "${#f[@]}" = 1 ] && [ -f "${f[0]}" ] || { log "the lab's inputs do not hold exactly one package $p"; return 1; }
    cp "${f[0]}" "$debs/"
  done
  commit=$(cat "$REL/NODE_COMMIT")
  kn_checkout "$commit" "$src7"
  # A run over an older Node would rehearse nothing of this release.
  grep -rq 'net.core.netdev_max_backlog *= *16384' "$src7/packaging" ||
    { log "NODE_REF $commit is not a bundle 7 commit: its packaging has no netdev_max_backlog line"; return 1; }
  # Four hours on a tree that is not the night's are four hours lost. A copy made before the commit of the night was set says
  # "unset": the run goes on, and the judge does not believe it.
  case $(kn_tree_want) in
  unset | "$(kn_tree "$src7")") ;;
  *) log "NODE_REF $commit has another tree than the Node commit the copy of the kit was made for"; return 1 ;;
  esac
  kn_checkout "$KN_OLD6_REF" "$src6"
  img=$(git -C "$REPO" show "$ADOPT_OLD_REF:deploy/docker/Dockerfile" | awk '$1 == "FROM" && $2 ~ /^golang:.*@sha256:/ { print $2; exit }')
  [ -n "$img" ] || { log "the old Dockerfile names no pinned Go image"; return 1; }
  printf '%s\n' "FROM $img AS build" "ENV CGO_ENABLED=0 GOFLAGS=-buildvcs=false" "WORKDIR /src" "COPY . ." \
    "RUN go build -trimpath -tags ctrlz_lab -o /out/ctrlz-node ./cmd/ctrlz-node" \
    "RUN go build -trimpath -o /out/ ./cmd/ctrlz-verify" "FROM scratch" "COPY --from=build /out/ /" >"$WORK/kn-node6.Dockerfile"
  docker build -q --network host -f "$WORK/kn-node6.Dockerfile" -o "$bin6" "$src6" >/dev/null
  t=$(now)
  rm -rf "$in/prebuilt/node-night" "$in/prebuilt/node-night.version" "$in/prebuilt/node-night.manifest.unsigned.json" \
    "$in/prebuilt/node-kit7" "$in/prebuilt/node-kit7.version" "$in/prebuilt/node-kit7.manifest.unsigned.json"
  "$in/tools/ctrlz-bundle" build --out "$in/prebuilt/node-night" --version 6 --min-version 5 --created "$((t - 7200))" \
    --expires "$((t + 31536000))" --packaging "$src6/packaging" --node-bin "$bin6/ctrlz-node" --verify-bin "$bin6/ctrlz-verify" \
    --debs "$debs"
  echo 6 >"$in/prebuilt/node-night.version"
  "$in/tools/ctrlz-bundle" build --out "$in/prebuilt/node-kit7" --version 7 --min-version 5 --created "$((t - 3600))" \
    --expires "$((t + 31536000))" --tag "${commit:0:7}" --packaging "$src7/packaging" --node-bin "$in/tools/ctrlz-node" \
    --verify-bin "$in/tools/ctrlz-verify" --debs "$debs"
  echo 7 >"$in/prebuilt/node-kit7.version"
}

# ---- the machines as the live ones are ---------------------------------------------------------------------------------------
# kn_root_login: the kit logs in as root, as on the live servers.
kn_root_login() {
  local r
  for r in panel node1 node2; do
    vms "$r" <<'SH'
set -eu
install -d -m 0700 /root/.ssh
install -m 0600 /home/ubuntu/.ssh/authorized_keys /root/.ssh/authorized_keys
SH
    ssh "${SSH_OPTS[@]}" "root@${IP4[$r]}" true || { log "$r takes no root login"; return 1; }
  done
}

kn_root_versions() {
  vms panel <<'SH' | tr '\n' ' '
cd /opt/ctrlz/deploy/compose && docker compose -p ctrlz exec -T -u postgres postgres psql -d ctrlz -X -At -c \
  "select coalesce(version_info->>'root_version', '-') from ctrlz.nodes order by slot" </dev/null
SH
}
# kn_root_v2: the live panel and nodes hold root version 2, and the kit's checks ask for it. ctrlz-host wants the host's keys
# where the new layout keeps them and cannot restart the services of the old one: it writes the trust files, which is what is
# asked of it here, and the compose project is restarted by hand.
kn_root_v2() {
  local end got=
  vm panel "mkdir -p $RD"
  vm_put panel "$REL/ctrlz-host" "$RD/ctrlz-host"
  vm_put panel "$REL/root-2.json" "$RD/root-2.json"
  vms panel "$RD" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/root.txt"
set -eu
[ ! -e /srv/ctrlz ] || { echo 'KN_SRV_EXISTS'; exit 1; }
install -d -m 0700 /srv/ctrlz /srv/ctrlz/secrets
for f in policy_key catalog_key; do install -m 0600 "/opt/ctrlz/secrets/$f" "/srv/ctrlz/secrets/$f"; done
chmod 0755 "$1/ctrlz-host"
rc=0
"$1/ctrlz-host" root install --yes "$1/root-2.json" </dev/null || rc=$?
echo "ROOT_INSTALL rc=$rc"
rm -rf /srv/ctrlz
test -s /etc/ctrlz/trust/roots/2.json
cd /opt/ctrlz/deploy/compose && docker compose -p ctrlz restart hub worker admin </dev/null
SH
  end=$(($(now) + 900))
  until [ "$got" = "2 2 " ]; do
    got=$(kn_root_versions) || got=
    [ "$(now)" -lt "$end" ] || { log "the nodes never reported root version 2: $got"; return 1; }
    sleep 10
  done
  admin_relogin
  adopt_fact root_versions "2 2"
}

# kn_signed_names: the baseline step asks each node's Unbound for signed names; the lab has neither them nor the internet's
# root key.
kn_signed_names() {
  local r anchors got
  anchors=$("$REL/faulttool" anchors --signed "$KN_SIGNED")
  [ -n "$anchors" ] || { log "the lab's authority printed no anchors"; return 1; }
  vms client "$RD" "$FAULT_SUFFIX" "$FAULT_ANSWER" "$KN_SIGNED" <<'SH'
set -e
pkill -f '[f]aulttool authority' || true
for i in $(seq 20); do pgrep -f '[f]aulttool authority' >/dev/null || break; sleep 1; done
cd "$1"
setsid nohup ./faulttool authority --suffix "$2" --answer "$3" --signed "$4" <root.hints >>authority.log 2>&1 &
sleep 2
pgrep -f '[f]aulttool authority' >/dev/null
SH
  for r in node1 node2; do
    vms "$r" "$anchors" <<'SH'
set -eu
{ grep '^lab-bogus\.com\.' /usr/share/dns/root.key
  printf '%s\n' "$1" | grep -v '^dnssec-failed\.org\.'
  printf 'dnssec-failed.org. IN DS 12345 13 2 %064d\n' 0
  echo '; the baseline step reads for the two root keys: 20326 38696'
} >/tmp/root.key
install -m 0644 /tmp/root.key /usr/share/dns/root.key
rm -f /tmp/root.key
systemctl restart ctrlz-unbound ctrlz-unbound-free
SH
    nf_serving "$r" 300 || { log "$r does not answer after the anchors were placed"; return 1; }
    got=$(vms "$r" <<'SH'
for i in $(seq 30); do
  a=$(dig +time=3 +tries=1 +dnssec +noall +comments -p 5300 @127.0.0.10 example.com A)
  b=$(dig +time=3 +tries=1 +noall +comments -p 5300 @127.0.0.10 dnssec-failed.org A)
  case $a in *NOERROR*' ad'*) case $b in *SERVFAIL*) echo ok; exit 0;; esac;; esac
  sleep 2
done
echo no
SH
)
    adopt_fact "signed_$r" "$got"
    [ "$got" = ok ] || { log "$r does not validate the lab's signed names"; return 1; }
  done
}

kn_peers_v6() {
  vm panel 'sudo -n ip -6 addr add 2001:db8:77::10/128 dev lo'
  vm node1 'sudo -n ip -6 addr add 2001:db8:77::11/128 dev lo'
  vm node2 'sudo -n ip -6 addr add 2001:db8:77::12/128 dev lo'
}

# kn_bundle5_store ROLE: the live nodes came to bundle 5 by an upgrade, so their agent's store holds it; the lab's node was
# installed with it and has only root's kept copy.
kn_bundle5_store() {
  vms "$1" <<'SH'
set -eu
if [ ! -e /var/lib/ctrlz/bundles/node/5 ]; then
  cp -r /var/lib/ctrlz-upgrade/node/5 /var/lib/ctrlz/bundles/node/5
  chown -R ctrlz-agent:ctrlz /var/lib/ctrlz/bundles/node/5
  find /var/lib/ctrlz/bundles/node/5 -type d -exec chmod 0700 {} +
fi
SH
}

step_kn_features() { step_nf_features; }
step_kn_xray() { step_nf_xray; }
step_kn_prepare() {
  local r
  nf_case prepare
  kn_root_login
  kn_root_v2
  kn_signed_names
  kn_peers_v6
  for r in node1 node2; do kn_bundle5_store "$r"; done
}

# kn_kit6_back ROLE: bundle 6 on the node and taken back, by the bundle 6 kit's own rollback-real.sh (kitback/), by hand after a
# completed upgrade, as the driver did.
kn_kit6_back() {
  local f rc=0
  vm "$1" "rm -rf $RD/kit6 && mkdir -p $RD/kit6"
  for f in b6-lib.sh b6-timers.sh b6-rollback.sh b6-nodechk.sh b6-upgrade.sh b6-verify.sh rollback-real.sh; do
    vm_put "$1" "$HERE/kitback/$f" "$RD/kit6/$f"
  done
  vms "$1" "$RD/kit6" "${IP4[panel]}" "${DNS_IP[$1]}" "ns1.$ZONE" <<'SH' 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/rollback-real.out" || rc=$?
set -e
install -d -m 0700 /root/kitback
install -m 0600 "$1"/*.sh /root/kitback/
rm -rf "$1"
sed -i "s/__LAB_PANEL_IP__/$2/" /root/kitback/b6-nodechk.sh
: >/root/ctrlz-lab-node
cd /root
rc=0
CTRLZ_LAB_NODE=1 bash /root/kitback/rollback-real.sh /root/kitback manual full "$3" "$4" </dev/null >/root/kitback/real.out 2>&1 || rc=$?
cat /root/kitback/real.out
rm -rf /root/kitback /root/ctrlz-lab-node
exit "$rc"
SH
  adopt_fact real_rc "$rc"
}

step_kn_live_node2() {
  nf_case live-node2
  nf_put node2 6 "$REL/night-node/node-6.ctrlz"
  nf_state node1 before
  nf_state node2 before
  kn_kit6_back node2
  nf_serving node2 300 || log "node2 did not answer by the customer's rule after its way back"
  nf_state node1 after
  nf_state node2 after
  grep -q '^real_rc=0$' "$OUT/adopt/$ADOPT_CASE/facts.txt"
}

# ---- the lab's copy of the bundle 7 kit --------------------------------------------------------------------------------------
# kn_check_copy ROOT PREFIX: every file of kit-diff.md under PREFIX is, but for the lines named there, the file the kit (or the
# panel helper) is. Prints how many files were held.
kn_check_copy() {
  local path lines sum count f got n=0
  while read -r path lines sum count; do
    case $path in "$2"/*) ;; *) continue ;; esac
    f=$1/${path#"$2"/}
    [ -f "$f" ] && [ "$(wc -l <"$f")" -eq "$count" ] || { log "$path of the copy has not its $count lines"; return 1; }
    if [ "$lines" = - ]; then got=$(sha256sum <"$f"); else got=$(sed "${lines//,/d;}d" "$f" | sha256sum); fi
    [ "${got%% *}" = "$sum" ] || { log "$path of the copy differs from the kit in a line kit-diff.md does not name"; return 1; }
    n=$((n + 1))
  done <"$HERE/kitnight/kit-diff.md"
  echo "$n"
}

# kn_values: what each placeholder of the copy stands for in this lab.
declare -gA KN_V=()
kn_values() {
  local old
  old=$(vms node1 <<'SH' | tr '\n' ' '
sha256sum /usr/local/bin/ctrlz-node /usr/local/sbin/ctrlz-verify | cut -c1-64
SH
)
  KN_V=(
    [PANEL]=${IP4[panel]} [N1]=${IP4[node1]} [N2]=${IP4[node2]}
    [N1_PX]=${PROXY_IP[node1]} [N2_PX]=${PROXY_IP[node2]} [N1_FREE]=${FREE_IP[node1]} [N2_FREE]=${FREE_IP[node2]}
    [N1_PRIV]=${IP4[node1]} [N2_PRIV]=${IP4[node2]} [PANEL_PRIV]=${IP4[panel]}
    [NET]=${IP4[panel]%.*} [HOSTS]="10|11|12|211|212|221|222"
    [V6]="${IP6[panel]%::*}:" [V6_RE]="${IP6[panel]%::*}:"
    # The lab's addresses lie inside a range the list holds already.
    [OUR_RANGE1]=10.0.0.0/8 [OUR_RANGE2]=10.0.0.0/8
    [ZONE]=$ZONE [ZONE2]="dns.t2.${ZONE#dns.}" [PANEL_HOST]=$PANEL_HOST [ADMIN_HOST]=$ADMIN_HOST [CLAIM_HOST]=$CLAIM_HOST
    [REFUSED_COMMIT]=ffffffff [NODE_MEM_MIN]=200
    [OLD_NODE]=${old%% *} [OLD_VERIFY]=$(awk '{print $2}' <<<"$old")
  )
  KN_V[PANEL_RE]=${KN_V[PANEL]//./\\.}
  KN_V[N1_RE]=${KN_V[N1]//./\\.}
  KN_V[N2_RE]=${KN_V[N2]//./\\.}
  KN_V[NET_RE]=${KN_V[NET]//./\\.}
  [ "${#KN_V[OLD_NODE]}" = 64 ] && [ "${#KN_V[OLD_VERIFY]}" = 64 ] || { log "node1's binaries could not be read"; return 1; }
}
kn_fill() { # FILE
  local k c
  c=$(cat "$1"; echo x)
  c=${c%x}
  for k in "${!KN_V[@]}"; do c=${c//"__LAB_${k}__"/"${KN_V[$k]}"}; done
  printf '%s' "$c" >"$1"
}

# kn_wrappers: the ssh and scp the kit finds first on its PATH.
kn_wrappers() {
  mkdir -p "$KN_W/bin" "$KN_W/home"
  {
    for r in panel node1 node2; do printf 'Host ctrlz-%s\n  HostName %s\n' "$r" "${IP4[$r]}"; done
    printf 'Host ctrlz-*\n  User root\n  IdentityFile %s\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n  LogLevel ERROR\n' "$WORK/id_lab"
  } >"$KN_W/ssh_config"
  cat >"$KN_W/bin/ssh" <<'SH'
#!/usr/bin/env bash
# The kit's ssh in the lab. The one command the night's clock window is read with answers 01:02 plus the time since the night
# began; every other call is ssh's.
W=$(cd "$(dirname "$0")/.." && pwd)
if [ -e "$W/night-start" ] && [ "${*: -1}" = 'date -u +%H%M' ]; then
  for a in "$@"; do
    [ "$a" = ctrlz-panel ] || continue
    s=$((62 * 60 + $(date +%s) - $(cat "$W/night-start")))
    printf '%02d%02d\n' $((s / 3600 % 24)) $((s / 60 % 60))
    exit 0
  done
fi
exec /usr/bin/ssh -F "$W/ssh_config" "$@"
SH
  cat >"$KN_W/bin/scp" <<'SH'
#!/usr/bin/env bash
exec /usr/bin/scp -F "$(cd "$(dirname "$0")/.." && pwd)/ssh_config" "$@"
SH
  chmod 0755 "$KN_W/bin/ssh" "$KN_W/bin/scp"
}
# kn_run CMD...: as the orchestrator's shell runs the kit: a clean environment, which the kit refuses to start without (it
# reads no hook from it), with the wrappers first on the PATH.
kn_run() { env -i PATH="$KN_W/bin:$PATH" HOME="$KN_W/home" LC_ALL=C "$@"; }

# kn_lab_bundle: what b7-step2.sh and b7-sign.sh leave beside the kit, from the lab's signed bundle 7.
kn_lab_bundle() {
  local in=${VMLAB_INPUTS:-$REL/inputs} commit files bv
  commit=$(cat "$REL/NODE_COMMIT")
  mkdir -p "$KN_K/node-bundle-7" "$KN_K/state"
  tar -C "$KN_K/node-bundle-7" -xf "$REL/kit7-node/node-7.ctrlz"
  files=$(find "$KN_K/node-bundle-7" -type f | wc -l)
  bv=$("$in/tools/ctrlz-node" version | head -1 | awk '{print $NF}')
  (
    cd "$KN_K"
    sha256sum node-bundle-7/manifest.json node-bundle-7/bin/ctrlz-node node-bundle-7/bin/ctrlz-verify >bundle7.sha256
    tar -C node-bundle-7 -cf b7.tar .
    sha256sum b7.tar >b7.tar.sha256
    (cd node-bundle-7 && LC_ALL=C find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum |
      awk '{p=$2; if (substr(p,1,1)=="*") p=substr(p,2); print $1 "  " p}' | sha256sum | cut -c1-64) >b7.tree.hash
    printf '%s\n' "$commit" >node-commit
    {
      echo "NODE_COMMIT=$commit"
      echo "BV=$bv"
      echo "NEW_NODE=$(sha256sum node-bundle-7/bin/ctrlz-node | cut -c1-64)"
      echo "NEW_VERIFY=$(sha256sum node-bundle-7/bin/ctrlz-verify | cut -c1-64)"
      echo "B7_FILES=$files"
      echo "B7_TAR_SHA256=$(cut -c1-64 b7.tar.sha256)"
      echo "B7_TREE=$(cat b7.tree.hash)"
    } >build-b7.txt
  )
  adopt_fact files "$files"
  adopt_fact bv "$bv"
  adopt_fact node_commit "$commit"
  adopt_fact node_tree "$(kn_tree "$WORK/kn-node7")"
  adopt_fact node_tree_want "$(kn_tree_want)"
  adopt_fact new_sha "$(sed -n 's/^NEW_NODE=//p' "$KN_K/build-b7.txt")"
}

# kn_slots: the hub's slot numbers of the two nodes, which the kit pins.
kn_slots() {
  local r n
  for r in node1 node2; do
    n=$(vms panel "$(state_get "node_id_$r")" <<'SH'
cd /opt/ctrlz/deploy/compose && echo "select slot from ctrlz.nodes where id = :'id'" |
  docker compose -p ctrlz exec -T -u postgres postgres psql -d ctrlz -X -At -v id="$1"
SH
)
    printf 'SLOT_N%s=%s\n' "${r#node}" "$n"
  done >"$KN_K/state/slots.env"
  adopt_fact slots "$(tr '\n' ' ' <"$KN_K/state/slots.env")"
}

# step_kn_kit: the copy filled, held to the kit, pinned by the kit's own scripts, and its helpers put on the panel.
step_kn_kit() {
  local f n hash anchor
  nf_case kit
  rm -rf "$KN_W"
  mkdir -p "$KN_K" "$KN_W/panel"
  cp -R "$HERE/kitnight/kit/." "$KN_K/"
  cp "$HERE/kitnight/panel/"*.sh "$KN_W/panel/"
  kn_values
  while IFS= read -r f; do kn_fill "$f"; done < <(find "$KN_K" "$KN_W/panel" -type f -name '*.sh')
  ! grep -rq '__LAB_' "$KN_K" "$KN_W/panel" || { log "a placeholder of the copy was not filled"; return 1; }
  n=$(kn_check_copy "$KN_K" kit)
  adopt_fact copy_kit "$n"
  n=$(kn_check_copy "$KN_W/panel" panel)
  adopt_fact copy_panel "$n"

  vm panel "mkdir -p $RD/helpers"
  for f in "$KN_W/panel/"*.sh; do vm_put panel "$f" "$RD/helpers/${f##*/}"; done
  vms panel "$RD/helpers" <<'SH'
set -eu
install -d -m 0700 /root/stage /root/stage/p6
install -m 0600 "$1"/*.sh /root/stage/
SH
  for f in SH_P4B:p4b SH_D82:d82 SH_PAIRGATE:p4b-pairgate SH_PROBECOUNT:p4b-probecount SH_PROBE:p4b-probe; do
    echo "${f%:*}=$(sha256sum "$KN_W/panel/${f#*:}.sh" | cut -c1-64)"
  done >"$KN_W/pins-p6.env"

  kn_lab_bundle
  kn_slots
  kn_wrappers
  kn_run P6_PINS="$KN_W/pins-p6.env" bash "$KN_K/b7-pins-gen.sh" 2>&1 | out_redact >"$OUT/adopt/$ADOPT_CASE/sums.out"
  kn_run bash "$KN_K/b7-sums.sh" 2>&1 | out_redact >>"$OUT/adopt/$ADOPT_CASE/sums.out"
  hash=$(sed -n 's/^SHA256SUMS .* sha256 \([0-9a-f]\{64\}\)$/\1/p' "$OUT/adopt/$ADOPT_CASE/sums.out")
  anchor=$(sed -n 's/^ANCHOR7 \([0-9a-f]\{64\}\)$/\1/p' "$OUT/adopt/$ADOPT_CASE/sums.out")
  { kn_run bash "$KN_K/check.sh" "$hash" && (cd "$KN_K/srvtest-b7" && kn_run bash check.sh "$anchor"); } 2>&1 |
    out_redact >>"$OUT/adopt/$ADOPT_CASE/sums.out"
  state_set kn_anchor "$anchor"
}

# kn_srv CASE FILE SCRIPT ARGS...: one script of srvtest-b7, its output into the case's FILE.
kn_srv() {
  local out=$OUT/adopt/$1/$2 rc=0
  shift 2
  (cd "$KN_K/srvtest-b7" && kn_run timeout 900 bash "$@") >"$KN_W/srv.raw" 2>&1 </dev/null || rc=$?
  out_redact <"$KN_W/srv.raw" >"$out"
  return "$rc"
}
# step_kn_last_night: the readings that the step of the last night left, which `b7-baseline.sh prep` wants: they are made now,
# after node2 went back, as the live ones were.
step_kn_last_night() {
  local st=$KN_K/srvtest-b7/state rc=0
  nf_case last-night
  mkdir -p "$st"
  printf 'want=1.14.0/5\nwant_n2=1.14.0/5\n' >"$st/node-release-want.env"
  echo 'version=lab' >"$st/xray-kept-n1.env"
  echo 'version=lab' >"$st/xray-kept-n2.env"
  kn_srv "$ADOPT_CASE" s01.out s01-baseline.sh || rc=1
  kn_srv "$ADOPT_CASE" s02.out s02-static-reads.sh --first || rc=1
  kn_srv "$ADOPT_CASE" d01.out d01-domain-snap.sh snap zoneA "$ZONE" || rc=1
  return "$rc"
}

# ---- the night ---------------------------------------------------------------------------------------------------------------
# kn_kit CASE SCRIPT ARGS...: one command of the night, its output, status, length and the panel clock it started at.
kn_kit() {
  local case=$1 rc=0 from
  shift
  from=$(now)
  adopt_fact sim_start "$(kn_sim)"
  kn_run timeout 3600 bash "$KN_K/$1" "${@:2}" >"$KN_W/$case.raw" 2>&1 </dev/null || rc=$?
  adopt_fact rc "$rc"
  adopt_fact seconds "$(($(now) - from))"
  out_redact <"$KN_W/$case.raw" >"$OUT/adopt/$case/out.txt"
}
kn_sim() {
  local s=$((62 * 60 + $(now) - $(cat "$KN_W/night-start")))
  printf '%02d%02d' $((s / 3600 % 24)) $((s / 60 % 60))
}
kn_anchor() { state_get kn_anchor; }

step_kn_night_prep() {
  nf_case night-prep
  now >"$KN_W/night-start"
  kn_kit "$ADOPT_CASE" b7-baseline.sh prep "$(kn_anchor)"
  grep -q -x 'PREP_OK' "$OUT/adopt/$ADOPT_CASE/out.txt"
}

# kn_run_case CASE N: `b7-node.sh run N` with the prober asking both nodes all the way.
kn_run_case() {
  local n=$2 other=node1
  [ "$n" = 2 ] || other=node2
  nf_begin "$1"
  nf_state "node$n" before
  nf_state "$other" before
  kn_kit "$1" b7-node.sh run "$n" "$(kn_anchor)"
  adopt_fact done "$(nf_client_time)"
  nf_serving "node$n" 300 || log "node$n did not answer by the customer's rule after its run"
  # Run 1 may take node2 back too, which has to answer again before it is looked at.
  nf_serving "$other" 300 || log "$other did not answer by the customer's rule after the run of node$n"
  sleep 30 # the prober sees the node as it stays
  nf_state "node$n" after
  nf_state "$other" after
  nf_end
  nf_gaps "$OUT/adopt/$1/dns.tsv" 2>"$OUT/adopt/$1/gaps.txt"
  kn_keep "$1" "$n"
}
# kn_keep CASE N: the probe files the driver judged, and its findings.
kn_keep() {
  local f
  for f in "probe-b7-n$2.txt:probe.txt" "probe-b7-n$2-soak.txt:soak.txt" "b7-n$2-findings.txt:findings.txt"; do
    [ ! -e "$KN_K/state/${f%:*}" ] || out_redact <"$KN_K/state/${f%:*}" >"$OUT/adopt/$1/${f#*:}"
  done
}
kn_accepted() { grep -q -x 'NODE_B7_ACCEPTED' "$OUT/adopt/$1/out.txt"; }

step_kn_run2() {
  kn_run_case night-run2 2
  kn_accepted night-run2
}
kn_baseline() { # N
  nf_case "night-base$1"
  kn_kit "$ADOPT_CASE" b7-baseline.sh "$1" "$(kn_anchor)"
  grep -q "^BASELINE_NODE_OK n$1 " "$OUT/adopt/$ADOPT_CASE/out.txt"
}
step_kn_base2() { kn_baseline 2; }
step_kn_run1() {
  kn_run_case night-run1 1
  kn_accepted night-run1
}
step_kn_base1() { kn_baseline 1; }

# ---- the fault of the second night -------------------------------------------------------------------------------------------
# kn_breaker_start NEW_SHA: node1 gets a real fault of the new release. Once the upgrade unit has ended, ctrlz-dns is killed,
# again every 20 s while bundle 7 is the running one and no way back is at work, eight times at most. A unit of Type=oneshot is
# `activating` while it runs, so the state is read and not `is-active`.
kn_breaker_start() {
  vms node1 "$1" <<'SH'
set -eu
cat >/root/kn-break.sh <<'B'
new=$1
n=0
while [ "$n" -lt 8 ]; do
  case $(systemctl show -p ActiveState --value ctrlz-upgrade-7.service) in
    active | activating | deactivating) ;;
    *)
      if [ "$(sha256sum /usr/local/bin/ctrlz-node | cut -c1-64)" = "$new" ] &&
        [ "$(sed -n 1p /etc/ctrlz/versions/node.running 2>/dev/null)" = 7 ] &&
        [ -z "$(systemctl list-units --all --plain --no-legend 'ctrlz-b7-rollback*.service' | awk '$3 == "active" || $3 == "activating"')" ] &&
        systemctl kill --signal=SIGKILL ctrlz-dns.service; then
        n=$((n + 1))
        echo "KN_KILLED $n"
        sleep 20
      fi
      ;;
  esac
  sleep 1
done
B
systemd-run --unit=vmlab-breaker --collect /bin/sh /root/kn-break.sh "$1"
SH
}
# kn_breaker_stop: how often it killed, as a fact of the case, and the unit gone.
kn_breaker_stop() {
  local n
  n=$(vms node1 <<'SH'
systemctl stop vmlab-breaker.service 2>/dev/null
journalctl -u vmlab-breaker.service -o cat --no-pager | grep -c '^KN_KILLED'
rm -f /root/kn-break.sh
SH
) || n=${n:-0}
  adopt_fact kills "$n"
}
step_kn_run1_broken() {
  kn_breaker_start "$(sed -n 's/^NEW_NODE=//p' "$KN_K/build-b7.txt")"
  kn_run_case night-run1 1
  kn_breaker_stop
  ! kn_accepted night-run1
}

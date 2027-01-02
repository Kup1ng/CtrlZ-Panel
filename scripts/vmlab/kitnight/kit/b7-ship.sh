set -eu
# a path that starts to drop packets must end the call, not hang it: the driver waits with a node whose window is closing (it also runs this under `timeout`)
ssh() { command ${SSH_BIN:-ssh} -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 "$@"; }
scp() { command ${SCP_BIN:-scp} -o BatchMode=yes -o ConnectTimeout=15 -o ServerAliveInterval=5 -o ServerAliveCountMax=3 -q "$@"; }
# b7-ship.sh: it puts bundle 7 into the store of ONE node. Run as: N=2 bash b7-ship.sh
# It refuses to run unless the baseline of the pre-checks exists on the node: the ship makes /var/lib/ctrlz/bundles/node/7, which the dirs baseline must have been taken without.
: "${N:?node number, 1 or 2}"
case $N in 1|2) ;; *) echo 'bad N'; exit 1;; esac
cd "$(dirname "$0")"
# the pins file is READ, never sourced: only KEY=<hex or dots> lines, each key once (the same function is in b7-node.sh)
load_pins() {
  local l k v seen=' '
  while IFS= read -r l || [ -n "$l" ]; do
    case $l in ''|'#'*) continue;; esac
    printf '%s' "$l" | grep -q -E '^(SH_[A-Z0-9_]+|SLOT_N[12]|NODE_COMMIT|BV|NEW_NODE|NEW_VERIFY|B7_FILES|B7_TAR_SHA256|B7_TREE)=[0-9a-f.]*$' || { echo 'PINS_FILE_BAD_LINE'; return 1; }
    k=${l%%=*}; v=${l#*=}
    case $seen in *" $k "*) echo 'PINS_FILE_DUPLICATE_KEY'; return 1;; esac
    seen="$seen$k "
    printf -v "$k" '%s' "$v"
  done < "$1"
}
load_pins ./pins-b7.env || exit 1
: "${B7_TAR_SHA256:?}"; : "${B7_TREE:?}"; : "${B7_FILES:?}"
TARSHA=$B7_TAR_SHA256; TREE=$B7_TREE; FILES=$B7_FILES
[ "$FILES" = 35 ] || { echo 'B7_FILES is not 35'; exit 1; }
HM=$(sed -n 1p bundle7.sha256 | cut -c1-64); HN=$(sed -n 2p bundle7.sha256 | cut -c1-64); HV=$(sed -n 3p bundle7.sha256 | cut -c1-64)
for h in "$HM" "$HN" "$HV"; do printf '%s' "$h" | grep -q -E '^[0-9a-f]{64}$' || { echo 'bundle7.sha256 does not hold three sha256 lines'; exit 1; }; done
[ "$(cut -c1-64 b7.tar.sha256)" = "$TARSHA" ] && [ "$(cat b7.tree.hash)" = "$TREE" ] || { echo 'the pins of b7.tar differ from its hash files'; exit 1; }
[ "$(sha256sum b7.tar | cut -c1-64)" = "$TARSHA" ] || { echo 'b7.tar changed since signing'; exit 1; }
N=ctrlz-node$N
ssh $N 'test -s /root/stage/pre-b7.epoch' </dev/null || { echo 'SHIP_NO_BASELINE: the pre-checks did not run on this node'; exit 1; }
ssh $N 'rm -rf /var/lib/ctrlz-stage && mkdir -m 0755 /var/lib/ctrlz-stage' </dev/null
scp b7.tar $N:/var/lib/ctrlz-stage/b7.tar
ssh $N 'cat > /var/lib/ctrlz-stage/agent-b7.sh && bash -n /var/lib/ctrlz-stage/agent-b7.sh' <<'REMOTE'
set -eu
umask 077
cd /
B=/var/lib/ctrlz/bundles/node; ST=/var/lib/ctrlz-stage
mkdir $B/7
tar -C $B/7 -xpf $ST/b7.tar --no-same-owner --no-same-permissions --no-wildcards
[ "$(find $B/7 -type l | wc -l)" = 0 ] || { echo SYMLINKS; exit 1; }
find $B/7 -type d -exec chmod 0700 {} +
find $B/7 -type f -exec chmod 0644 {} +
chmod 0755 $B/7/bin/ctrlz-node $B/7/bin/ctrlz-verify $B/7/packaging/install/apply.sh $B/7/packaging/install/node.sh
cd $B/7
{ [ "$(find . -type f -perm 0755 | wc -l)" = 4 ] && [ "$(find . -type f ! -perm 0755 ! -perm 0644 | wc -l)" = 0 ] && [ "$(find . -type d ! -perm 0700 | wc -l)" = 0 ]; } || { echo MODES_BAD; exit 1; }
{ [ "$(find . ! -user ctrlz-agent | wc -l)" = 0 ] && [ "$(find . ! -group ctrlz | wc -l)" = 0 ]; } || { echo GROUP_BAD; exit 1; }
echo "TREE $(LC_ALL=C find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum | awk '{p=$2; if (substr(p,1,1)=="*") p=substr(p,2); print $1 "  " p}' | sha256sum | cut -c1-64)"
echo "FILES $(find . -type f | wc -l)"
sha256sum manifest.json bin/ctrlz-node bin/ctrlz-verify | cut -c1-64
REMOTE
ssh $N 'cat > /root/stage/b7-s12.sh && bash -n /root/stage/b7-s12.sh' <<'REMOTE'
set -eu
ST=/var/lib/ctrlz-stage
EXPTAR=${1:?}; EXPTREE=${2:?}; EXPM=${3:?}; EXPN=${4:?}; EXPV=${5:?}; EXPFILES=${6:?}
[ "$(sha256sum $ST/b7.tar | cut -c1-64)" = "$EXPTAR" ] || { echo TAR_HASH_DIFF; exit 1; }
n=$(tar -tvf $ST/b7.tar | grep -c -E '^[lh]' || true); [ "$n" = 0 ] || { echo "the archive holds $n links"; exit 1; }
w=$(tar -tf $ST/b7.tar | grep -c -E '^/|(^|/)[.][.](/|$)' || true); [ "$w" = 0 ] || { echo 'the archive holds an absolute or .. path'; exit 1; }
chmod 0644 $ST/b7.tar $ST/agent-b7.sh
getent passwd ctrlz-agent > /dev/null
getent group ctrlz > /dev/null
OUT=$(runuser -u ctrlz-agent -g ctrlz -- bash $ST/agent-b7.sh 2>&1) || { echo "$OUT"; echo AGENT12_FAILED; exit 1; }
echo "$OUT"
TREE=$(echo "$OUT" | awk '$1=="TREE"{print $2}')
[ "$TREE" = "$EXPTREE" ] || { echo "TREE_HASH_DIFF local $EXPTREE remote $TREE"; exit 1; }
echo TREE_HASH_EQUAL
[ "$(echo "$OUT" | awk '$1=="FILES"{print $2}')" = "$EXPFILES" ] || { echo "the store does not hold $EXPFILES files"; exit 1; }
H=$(echo "$OUT" | grep -E '^[0-9a-f]{64}$' | tr '\n' ' ')
[ "$H" = "$EXPM $EXPN $EXPV " ] || { echo FILE_HASH_DIFF; exit 1; }
echo FILE_HASHES_EQUAL
rm -rf $ST
ls /var/lib/ctrlz/bundles/node
REMOTE
ssh $N "bash /root/stage/b7-s12.sh $TARSHA $TREE $HM $HN $HV $FILES" </dev/null

#!/bin/bash
# b7-pins-gen.sh [--draft]: after b7-sign.sh. It writes the built binaries' hashes into b7-lib.sh (they travel to the node with it), pins-b7.env from the files and
# build-b7.txt, and the anchor of the pins into b7-node.sh. Then run b7-sums.sh. --draft: the same before a build exists, so the kit can be summed and reviewed; a
# driver of a draft refuses with NOT_BUILT. The panel helper hashes are copied from pins-p6.env as they are: those files are not ours.
set -eu
cd "$(dirname "$0")"
P6=${P6_PINS:-../pins-p6.env}
h() { sha256sum "$1" | cut -c1-64; }
get() { sed -n "s/^$1=\([0-9a-f.]*\)\$/\1/p" build-b7.txt 2> /dev/null | head -1; }
C=$(tr -d ' \r\n' < node-commit); BV=''; NN=''; NV=''; FILES=35; TAR=''; TREE=''
# the hub's slot numbers of the two nodes: read once here, then pinned like everything else the driver decides by
S1=$(sed -n 's/^SLOT_N1=\([0-9][0-9]*\)$/\1/p' state/slots.env | head -1); S2=$(sed -n 's/^SLOT_N2=\([0-9][0-9]*\)$/\1/p' state/slots.env | head -1)
[ -n "$S1" ] && [ -n "$S2" ] || { echo 'NO_SLOTS state/slots.env holds no SLOT_N1 and SLOT_N2'; exit 1; }
if [ "${1:-}" != --draft ]; then
  case $C in 0000000000000000000000000000000000000000) echo 'NOT_BUILT node-commit is not set (or use --draft)'; exit 1;; __LAB_REFUSED_COMMIT__*) echo 'NODE_COMMIT_REFUSED (Plan.md D203)'; exit 1;; esac
  test -s build-b7.txt || { echo 'NOT_BUILT: build-b7.txt is missing (or use --draft)'; exit 1; }
  [ "$(get NODE_COMMIT)" = "$C" ] || { echo 'BUILD_IS_NOT_OF_node-commit'; exit 1; }
  BV=$(get BV); NN=$(get NEW_NODE); NV=$(get NEW_VERIFY); FILES=$(get B7_FILES); TAR=$(get B7_TAR_SHA256); TREE=$(get B7_TREE)
  for v in "$NN" "$NV" "$TAR" "$TREE"; do printf '%s' "$v" | grep -q -E '^[0-9a-f]{64}$' || { echo 'BUILD_RECORD_INCOMPLETE: was b7-sign.sh run?'; exit 1; }; done
  [ -n "$BV" ] && [ "$FILES" = 35 ] || { echo BUILD_RECORD_INCOMPLETE; exit 1; }
fi
sed -i -e "s/^: \"\${B7_NEW_NODE:=.*}\"\$/: \"\${B7_NEW_NODE:=${NN:-none}}\"/" -e "s/^: \"\${B7_NEW_VERIFY:=.*}\"\$/: \"\${B7_NEW_VERIFY:=${NV:-none}}\"/" b7-lib.sh
grep -q -x -F ": \"\${B7_NEW_NODE:=${NN:-none}}\"" b7-lib.sh && grep -q -x -F ": \"\${B7_NEW_VERIFY:=${NV:-none}}\"" b7-lib.sh || { echo 'the hashes were not written into b7-lib.sh'; exit 1; }
{
  echo '# written by b7-pins-gen.sh; read by b7-node.sh and b7-ship.sh, never sourced'
  for p in LIB:lib TIMERS:timers ROLLBACK:rollback NODECHK:nodechk UPGRADE:upgrade VERIFY:verify PROBE:probe SHIP:ship ENC:enc BASELINE:baseline; do echo "SH_B7_${p%:*}=$(h "b7-${p#*:}.sh")"; done
  echo "SLOT_N1=$S1"; echo "SLOT_N2=$S2"
  for k in SH_P4B SH_D82 SH_PAIRGATE SH_PROBECOUNT SH_PROBE; do grep "^$k=" "$P6" | tr -d '\r'; done
  echo "NODE_COMMIT=$C"
  echo "BV=$BV"
  echo "NEW_NODE=$NN"
  echo "NEW_VERIFY=$NV"
  echo "B7_FILES=$FILES"
  echo "B7_TAR_SHA256=$TAR"
  echo "B7_TREE=$TREE"
} > pins-b7.env
anchor=$(grep -v -E '^(#|$)' pins-b7.env | sha256sum | cut -c1-64)
sed -i "s/^ANCHOR=none\$\|^ANCHOR=[0-9a-f]\{64\}\$/ANCHOR=$anchor/" b7-node.sh
grep -q -x "ANCHOR=$anchor" b7-node.sh || { echo 'the anchor was not written into b7-node.sh'; exit 1; }
echo "PINS_B7_WRITTEN $anchor"

set -u
. /root/stage/p4b.sh
want='1:w=false,h=false,r=false 2:w=false,h=false,r=false'
a=$(pairstate); sleep 30; b=$(pairstate)
echo "$a"; echo "$b"
[ "$a" = "$want" ] && [ "$b" = "$want" ] || { echo PAIR_NOT_NORMAL; exit 1; }
for ip in __LAB_N1__ __LAB_N2__; do r=$(plain $ip); echo "$r"; case "$r" in *' REFUSED answers=0') ;; *) echo "PLAIN_NOT_REFUSED $ip"; exit 1;; esac; done
echo "open_alerts=$(psqlro 'select count(*) from ctrlz.alerts where resolved_at is null')"
echo PAIR_NORMAL

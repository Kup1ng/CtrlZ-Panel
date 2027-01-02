set -u
export LC_ALL=C
IP=$1; F=$2; NL=$3; MAX=$4
for i in $(seq 1 90); do [ "$(wc -l < $F)" -ge "$NL" ] && break; sleep 5; done
n=$(grep -c -E "$IP +answers=" $F || true)
echo "$IP timeouts=$n lines=$(wc -l < $F)"
tail -2 $F
[ "$(wc -l < $F)" -ge "$NL" ] || { echo PROBE_INCOMPLETE; exit 1; }
[ "$n" -le "$MAX" ] || { echo "TOO_MANY_TIMEOUTS for $IP (max $MAX)"; exit 1; }
case "$(tail -1 $F)" in *"$IP REFUSED answers=0"*) ;; *) echo "NOT_BACK $IP"; exit 1;; esac
echo PROBE_OK

. /root/stage/d82.sh
export LC_ALL=C
dcw() ( cd /opt/ctrlz/deploy/compose && dc "$@" )
psqlro() { dcw exec -T -u postgres -e PGOPTIONS='-c default_transaction_read_only=on' postgres psql -d ctrlz -X -At -F '|' -c "$1" </dev/null; }
healthy() { case "$(dcw ps "$1" --format '{{.Status}}' </dev/null)" in *'(healthy)'*) return 0;; esac; return 1; }
svcbad() { dcw ps -a --format '{{.Service}} {{.Status}}' </dev/null | grep -v -E '[(]healthy[)]|Exited [(]0[)]|^caddy ' || true; }
waitstack() { local i; for i in $(seq 1 "$1"); do [ -z "$(svcbad)" ] && return 0; sleep 5; done; return 1; }
kept() ( export LC_ALL=C; cd /opt/ctrlz; for p in secrets deploy/compose/.env deploy/compose/.env.domain-apply.lock deploy/bundles/root.json deploy/bundles/node deploy/chrony/nts deploy/chrony/nts-mark; do find "$p" -printf '%p %u:%g %m %s\n'; done | sort; getfacl -p -R deploy/chrony/nts 2>/dev/null; find secrets deploy/compose/.env deploy/chrony/nts deploy/bundles/root.json deploy/bundles/node -type f -exec sha256sum {} + 2>/dev/null | sort -k2 )
kpaths() { awk '{p=$2; if (length($2)==64 && $2 ~ /^[0-9a-f]+$/) p=$3; print $1, p}'; }
dirmodes() ( cd /opt/ctrlz; stat -c '%a %U:%G %n' deploy/chrony/nts deploy/chrony/nts-mark deploy/bundles deploy/bundles/node; getfacl -p deploy/chrony/nts )
pairstate() { psqlro "select string_agg(slot||':w='||dns_withdrawn::text||',h='||dns_hold::text||',r='||role_held::text, ' ' order by slot) from ctrlz.nodes"; }
hostsnap() { local h; for h in __LAB_PANEL_HOST__ __LAB_ADMIN_HOST__ __LAB_CLAIM_HOST__; do printf '%s %s ' "$h" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 --resolve $h:443:127.0.0.1 https://$h/ </dev/null)"; echo | openssl s_client -connect 127.0.0.1:443 -servername $h 2>/dev/null | openssl x509 -noout -serial -enddate | tr '\n' ' '; echo; done; }
probe() { local i; for i in $(seq 1 "${1:-12}"); do echo "$(date -u +%T) $(plain __LAB_N1__) | $(plain __LAB_N2__)"; sleep "${2:-10}"; done; }

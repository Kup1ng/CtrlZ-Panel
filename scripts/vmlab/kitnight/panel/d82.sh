cd /opt/ctrlz/deploy/compose
dc() { docker compose -p ctrlz "$@"; }
psqlro() { dc exec -T -u postgres -e PGOPTIONS='-c default_transaction_read_only=on' postgres psql -d ctrlz -X -At -F '|' -c "$1"; }
nfthash() { for t in 'inet ctrlz' 'inet ctrlz_panel' 'ip nat' 'ip filter' 'ip6 nat' 'ip6 filter' 'ip raw' 'ip6 raw'; do printf '%s %s\n' "$t" "$(nft list table $t 2>/dev/null | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/g' | sha256sum | cut -c1-64)"; done; }
plain() { out=$(dig +time=2 +tries=1 @"$1" "${2:-example.com}" A 2>&1); echo "$1 $(printf '%s' "$out" | sed -n 's/.*status: \([A-Z]*\),.*/\1/p') answers=$(printf '%s' "$out" | grep -c -E '^[^;].*[[:space:]]IN[[:space:]]+A[[:space:]]')"; }
kept() { cd /opt/ctrlz; for p in secrets deploy/compose/.env deploy/compose/.env.domain-apply.lock deploy/bundles/root.json deploy/bundles/node deploy/chrony/nts deploy/chrony/nts-mark; do find "$p" -printf '%p %u:%g %m %s\n'; done | sort; getfacl -p -R deploy/chrony/nts 2>/dev/null; find secrets deploy/compose/.env deploy/chrony/nts deploy/bundles/root.json deploy/bundles/node -type f -exec sha256sum {} + 2>/dev/null | sort -k2; }

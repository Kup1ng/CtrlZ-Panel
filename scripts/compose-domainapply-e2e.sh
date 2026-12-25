# The domain-apply step on a real Compose stack (T-344, T-346; p4-nodes 10.4, p6-ops 5.6 and 5.11). scripts/compose-upgrade-smoke.sh
# sources this file at its end and calls domainapply_e2e with the stack of its old release up in the release layout: release.yml
# beside the Compose file of a release directory, compose.env outside it, loaded image tags and the pinned Caddy. Only here does
# scripts/domain-apply.sh run against a real Docker: the database login, secrets, mounts and volume write of its one-shot, the .env
# rename, the recreate, `caddy validate` inside the running Caddy and the restart. internal/lint asks the script's order of a stub
# docker and internal/domainapply asks the one-shot of a directory; neither can say what Caddy then serves.
#
# What it shows, in this order:
#   1. new hosts saved in the admin: the old hosts keep serving and apply_pending is true;
#   2. a panel and an admin pair uploaded through POST /certificates: nothing that is served changes;
#   3. domain-apply.sh: the new hosts hand out those leaves (read by a handshake on Caddy's 443), the old ones are not served,
#      the applied certificate ids are recorded and apply_pending is false;
#   4. a newer panel pair and domain-apply.sh --certs-only: the new serial after exactly one start of Caddy;
#   5. a file that `caddy validate` refuses: exit 1, the old snippets back, Caddy not restarted, the old leaf served, nothing recorded;
#   6. the panel rows retired and domain-apply.sh again: the panel and claim hosts are back on Caddy's private CA.
#
# One thing is not what a release runs: admin and domain-apply use the lab build (deploy/docker/lab.Dockerfile, the release build
# with the tag ctrlz_lab). Both judge a chain against the public roots embedded in the binary, only the lab build also reads a test
# CA (internal/certcheck/lab.go), and no public CA signs these names. Nothing more is fetched: the build takes its module layer
# from the one this job just made, and the CA and the pairs are made here. Keys and passwords stay in the run's private directory.
#
# It reads what its caller set (here, work, out, releases, old, envfile, https_port, panel_host, admin_host, made_tags and the
# functions db, cid, fail, say, mask, until_ok) and runs last: it rewrites compose.env and the old release's release.yml.

# The caller's dc, with a bound: a compose call that hangs ends the step that made it and not the job's hour.
da_dc() { timeout 300 docker compose -f "$rdir/deploy/compose/docker-compose.yml" -f "$rdir/deploy/compose/release.yml" --env-file "$envfile" "$@"; }
da_fail() { fail "domain-apply e2e, $da_step: $*"; }
da_begin() {
  da_step=$1
  say "domain-apply e2e: $da_step"
}

# da_pair NAME DAYS HOST..: NAME.key and NAME.pem, a leaf of the run's CA for the hosts.
da_pair() {
  da_name=$1
  da_days=$2
  shift 2
  da_san=""
  for da_h in "$@"; do da_san="$da_san${da_san:+,}DNS:$da_h"; done
  cat >"$da/$da_name.ext" <<EOF
subjectAltName=$da_san
extendedKeyUsage=serverAuth
basicConstraints=CA:FALSE
EOF
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$da_h" -keyout "$da/$da_name.key" -out "$da/$da_name.csr" 2>/dev/null &&
    openssl x509 -req -in "$da/$da_name.csr" -CA "$da/ca.pem" -CAkey "$da/ca.key" -CAcreateserial -days "$da_days" \
      -extfile "$da/$da_name.ext" -out "$da/$da_name.pem" 2>/dev/null || da_fail "the pair $da_name was not made"
}
# The line `serial=...` of a pair, as da_leaf prints it for what Caddy hands out.
da_serial() { openssl x509 -noout -serial -in "$da/$1.pem"; }

# da_leaf HOST: serial and issuer of the certificate Caddy hands out on its 443 for HOST; nothing when the handshake fails.
da_leaf() {
  timeout 10 openssl s_client -connect "127.0.0.1:$https_port" -servername "$1" </dev/null 2>/dev/null |
    openssl x509 -noout -serial -issuer 2>/dev/null || :
}
da_serves() { da_leaf "$1" | grep -qx "$2"; }
da_private() { da_leaf "$1" | grep -q '^issuer=.*Caddy Local Authority'; }
# The chain and the name verify against the run's CA alone.
da_trusted() { curl -s -o /dev/null --max-time 10 --cacert "$da/ca.pem" --resolve "$1:$https_port:127.0.0.1" "https://$1:$https_port/"; }
# The api answers for this host: the site of the Caddyfile, the process's Host gate and the process are there.
da_panel_answers() {
  curl -sk --max-time 10 --resolve "$1:$https_port:127.0.0.1" "https://$1:$https_port/api/v1/auth/config" | grep -q registration_mode
}
da_admin_answers() {
  da_code=$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 --resolve "$1:$https_port:127.0.0.1" "https://$1:$https_port/api/v1/me" || :)
  [ "$da_code" = 401 ]
}
# Before domain-apply: the hosts that work go on working, on the private CA, and the saved ones are not served.
da_old_hosts() {
  da_panel_answers "$panel_host" || da_fail "the old panel host does not answer"
  da_admin_answers "$admin_host" || da_fail "the old admin host does not answer"
  if da_panel_answers "$da_panel" || da_admin_answers "$da_admin"; then da_fail "a new host is served before domain-apply"; fi
  if ! da_private "$panel_host" || ! da_private "$admin_host"; then da_fail "an old host is not on Caddy's private CA"; fi
}

# da_api HOST COMMAND ..: the admin API at HOST (scripts/domainapply-e2e-api.mjs). Both roots are given, so that one call reaches a
# host before and after it is applied.
da_api() {
  da_host=$1
  da_cmd=$2
  shift 2
  timeout 300 node "$here/scripts/domainapply-e2e-api.mjs" "$da_cmd" --state "$da/state.json" --host "$da_host" --port "$https_port" \
    --ca "$da/caddy-root.crt" --ca "$da/ca.pem" "$@" </dev/null || da_fail "the admin API step '$da_cmd' failed"
}
# da_upload KIND NAME prints the id of the new row.
da_upload() { da_api "$da_at" upload --kind "$1" --chain "$da/$2.pem" --key "$da/$2.key"; }

# da_apply STATUS ARG..: the script of the release directory, as root runs it on a server, ends with STATUS.
da_apply() {
  da_want=$1
  shift
  da_rc=0
  timeout 600 sh "$releases/$old/scripts/domain-apply.sh" "$@" >"$da/apply.log" 2>&1 </dev/null || da_rc=$?
  [ "$da_rc" = "$da_want" ] || { tail -n 30 "$da/apply.log" | mask >&2; da_fail "domain-apply.sh $* ended with $da_rc, not $da_want"; }
}
da_said() { grep -qF "$1" "$da/apply.log" || { tail -n 30 "$da/apply.log" | mask >&2; da_fail "domain-apply.sh did not say: $1"; }; }

# The certificate ids the database records as applied, for the panel, claim and admin hosts.
da_applied() {
  db "SELECT concat_ws(' ', coalesce(applied_panel_cert_id::text, '-'), coalesce(applied_claim_cert_id::text, '-'), coalesce(applied_admin_cert_id::text, '-')) FROM ctrlz.domain_settings"
}
da_recorded() {
  da_got=$(da_applied) || da_fail "the applied certificates cannot be read"
  [ "$da_got" = "$1" ] || da_fail "the database records '$da_got' as applied, not '$1'"
}

# da_starts CONTAINER SINCE: how many times the container was started from the second SINCE on.
da_starts() {
  # An answer of its own first: a docker that could not say must not read as no start.
  da_events=$(docker events --since "$2" --until "$(($(date +%s) + 1))" --filter event=start --filter "container=$1" --format '{{.Action}}') ||
    da_fail "docker events cannot be read"
  printf '%s\n' "$da_events" | grep -c . || :
}
da_volume() { da_dc exec -T caddy ls /data/ctrlz-tls </dev/null; }
# da_snippet_names HOST ID: the snippet of the host names the pair of that row.
da_snippet_names() {
  da_dc exec -T caddy cat "/data/ctrlz-tls/$1.caddy" </dev/null | grep -qF "panel.$2.crt" || da_fail "the snippet of $1 does not name the row it should"
}
# A run that ended leaves no snippet that --certs-only kept.
da_nothing_kept() {
  da_files=$(da_volume) || da_fail "the Caddy volume cannot be listed"
  if printf '%s\n' "$da_files" | grep -q '\.prev$'; then da_fail "a kept snippet is left in the volume"; fi
}

domainapply_e2e() {
  da="$work/domainapply"
  mkdir -p "$da"
  rdir="$releases/$old"
  da_panel=panel.e2e.test
  da_admin=admin.e2e.test
  # certcheck.ClaimHost of the panel host: domain-apply serves it on the panel row that names it.
  da_claim=verify.e2e.test

  da_begin "the lab build, a test CA and its pairs"
  command -v node >/dev/null 2>&1 || da_fail "no node on the PATH: the admin API half is a Node script"
  da_lab="ctrlz/panel:$old-lab"
  made_tags="$made_tags $da_lab"
  timeout 1200 docker build --progress=plain -f deploy/docker/lab.Dockerfile -t "$da_lab" . >"$da/build.log" 2>&1 ||
    { tail -n 40 "$da/build.log" >&2; da_fail "the lab build of the image did not build"; }
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 200 -subj '/CN=ctrlz domain-apply e2e CA' \
    -keyout "$da/ca.key" -out "$da/ca.pem" 2>/dev/null || da_fail "the test CA was not made"
  # Of two rows that cover a host the later end wins (4.3), so each newer panel pair ends later than the one before.
  da_pair panel1 30 "$da_panel" "$da_claim"
  da_pair panel2 60 "$da_panel" "$da_claim"
  da_pair panel3 90 "$da_panel" "$da_claim"
  da_pair admin 30 "$da_admin"
  # admin judges the upload and domain-apply the choice: those two of release.yml get the lab build and the test CA.
  da_yml="$rdir/deploy/compose/release.yml"
  awk -v img="$da_lab" -v ca="$da/ca.pem" '
    /^  [a-z0-9-]+:$/ { lab = ($1 == "admin:" || $1 == "domain-apply:") }
    lab && $1 == "image:" { print "    image: " img; next }
    { print }
    lab && $1 == "CTRLZ_VERSION:" {
      print "      CTRLZ_LAB_ROOTS_FILE: /lab-roots.pem"
      print "    volumes:"
      print "      - " ca ":/lab-roots.pem:ro"
    }' "$da_yml" >"$da/release.yml" || da_fail "release.yml was not rewritten"
  cp "$da/release.yml" "$da_yml"
  if [ "$(grep -c CTRLZ_LAB_ROOTS_FILE "$da_yml")" != 2 ] || [ "$(grep -cF "image: $da_lab" "$da_yml")" != 2 ]; then
    da_fail "release.yml has not the shape this step rewrites (admin and domain-apply)"
  fi
  da_dc up -d --no-deps --force-recreate --wait --wait-timeout 120 admin >"$da/up.log" 2>&1 </dev/null ||
    { tail -n 20 "$da/up.log" | mask >&2; da_fail "admin did not come up on the lab build"; }
  # A new one-time password for the admin of this run: the server's own way in, and the upload asks for a full admin sign-in.
  da_dc run --rm --no-deps -T -v "$out:/out" admin-cli ctrlz-admin reset-password --user upgrade-smoke --out-file /out/otp >"$da/reset.log" 2>&1 </dev/null ||
    { tail -n 20 "$da/reset.log" | mask >&2; da_fail "reset-password failed"; }
  da_dc cp caddy:/data/caddy/pki/authorities/local/root.crt "$da/caddy-root.crt" >/dev/null 2>&1 ||
    da_fail "no root certificate of Caddy's private CA"
  da_api "$admin_host" enrol --otp "$out/otp" --username upgrade-smoke
  rm -f "$out/otp"

  # Catches: PUT /settings/domain, or anything before domain-apply, moving the Host gate or Caddy to the saved hosts.
  da_begin "new hosts saved, not applied"
  da_api "$admin_host" hosts --panel "$da_panel" --admin "$da_admin" --zone dns.e2e.test
  [ "$(da_api "$admin_host" pending)" = true ] || da_fail "apply_pending is not true"
  da_old_hosts

  # Catches: an upload that reaches Caddy by itself.
  da_begin "a panel and an admin pair uploaded"
  da_at=$admin_host
  da_id1=$(da_upload panel panel1)
  da_id_admin=$(da_upload admin admin)
  da_old_hosts

  # Catches: a one-shot that cannot log in (its address in pg_hba.conf), lacks a secret or a mount, or writes where Caddy does not
  # read; a snippet Caddy does not take; a recreate that leaves out caddy, api or admin; applied ids that are not recorded.
  da_begin "domain-apply.sh"
  da_apply 0
  da_said "domain-apply: done"
  until_ok "$da_step: the uploaded leaf on $da_panel" da_serves "$da_panel" "$(da_serial panel1)"
  until_ok "$da_step: the uploaded leaf on $da_claim" da_serves "$da_claim" "$(da_serial panel1)"
  until_ok "$da_step: the uploaded leaf on $da_admin" da_serves "$da_admin" "$(da_serial admin)"
  for da_h in "$da_panel" "$da_claim" "$da_admin"; do
    da_trusted "$da_h" || da_fail "the chain of $da_h does not verify against the test CA"
  done
  until_ok "$da_step: the api on $da_panel" da_panel_answers "$da_panel"
  until_ok "$da_step: the admin api on $da_admin" da_admin_answers "$da_admin"
  if da_panel_answers "$panel_host" || da_admin_answers "$admin_host"; then da_fail "an old host is still served"; fi
  # The hub excludes the two hosts from what a block page may sign for (p4b-proxy 10.3) and the worker issues their certificates:
  # both run with the ones of the new file.
  for da_svc in hub worker; do
    da_env=$(docker inspect --format '{{range .Config.Env}}{{println .}}{{end}}' "$(cid "$da_svc")") || da_fail "$da_svc cannot be inspected"
    for da_h in "CTRLZ_PANEL_HOST=$da_panel" "CTRLZ_ADMIN_HOST=$da_admin"; do
      printf '%s\n' "$da_env" | grep -qxF "$da_h" || da_fail "$da_svc does not run with $da_h"
    done
  done
  da_recorded "$da_id1 $da_id1 $da_id_admin"
  [ "$(da_api "$da_admin" pending)" = false ] || da_fail "apply_pending is still true"

  # Catches: --certs-only without a restart, with a recreate or with two restarts; a commit that records nothing.
  da_begin "a newer panel pair and domain-apply.sh --certs-only"
  da_at=$da_admin
  da_id2=$(da_upload panel panel2)
  da_caddy=$(cid caddy)
  sleep 1 # events are asked by the second: the recreate of the run before must lie before it
  da_since=$(date +%s)
  da_apply 0 --certs-only
  da_said "domain-apply: certificates applied"
  until_ok "$da_step: the newer leaf on $da_panel" da_serves "$da_panel" "$(da_serial panel2)"
  until_ok "$da_step: the newer leaf on $da_claim" da_serves "$da_claim" "$(da_serial panel2)"
  [ "$(cid caddy)" = "$da_caddy" ] || da_fail "caddy was recreated, not restarted"
  da_n=$(da_starts "$da_caddy" "$da_since")
  [ "$da_n" = 1 ] || da_fail "caddy was started $da_n times, not once"
  da_serves "$da_admin" "$(da_serial admin)" || da_fail "the admin leaf changed"
  da_recorded "$da_id2 $da_id2 $da_id_admin"
  da_nothing_kept

  # Catches: no validate, a restart on refused files, kept snippets not put back, a commit after a refusal, an exit code of 0.
  da_begin "files caddy validate refuses"
  da_id3=$(da_upload panel panel3)
  # A file the Caddyfile's import matches (.cadd?) and the one-shot never writes or removes, so the next validate must refuse.
  da_dc exec -T caddy sh -c 'cat >"/data/ctrlz-tls/$0.caddz"' "$da_panel" <<'EOF' || da_fail "the refused file was not written"
ctrlz_e2e_is_no_caddy_directive
EOF
  sleep 1
  da_since=$(date +%s)
  da_apply 1 --certs-only
  da_said "caddy validate did not pass"
  da_n=$(da_starts "$da_caddy" "$da_since")
  [ "$da_n" = 0 ] || da_fail "caddy was started $da_n times on refused files"
  da_serves "$da_panel" "$(da_serial panel2)" || da_fail "the old panel leaf is not served"
  da_snippet_names "$da_panel" "$da_id2"
  da_snippet_names "$da_claim" "$da_id2"
  da_nothing_kept
  da_recorded "$da_id2 $da_id2 $da_id_admin"
  da_dc exec -T caddy rm "/data/ctrlz-tls/$da_panel.caddz" </dev/null || da_fail "the refused file was not removed"

  # Catches: a retired row still served, its snippet left behind, its pair and key left in the volume by the prune.
  da_begin "the panel rows retired and domain-apply.sh again"
  da_api "$da_admin" retire --id "$da_id1" --id "$da_id2" --id "$da_id3"
  da_serves "$da_panel" "$(da_serial panel2)" || da_fail "retiring alone changed what is served"
  da_apply 0
  da_said "domain-apply: done"
  until_ok "$da_step: the private CA on $da_panel" da_private "$da_panel"
  until_ok "$da_step: the private CA on $da_claim" da_private "$da_claim"
  until_ok "$da_step: the api on $da_panel" da_panel_answers "$da_panel"
  until_ok "$da_step: the admin leaf on $da_admin" da_serves "$da_admin" "$(da_serial admin)"
  da_recorded "- - $da_id_admin"
  da_files=$(da_volume) || da_fail "the Caddy volume cannot be listed"
  if printf '%s\n' "$da_files" | grep -q '^panel\.'; then da_fail "a retired pair is left in the volume"; fi
  say "domain-apply e2e: ok"
}

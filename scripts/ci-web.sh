#!/bin/sh
# Local CI for the web tier: both Next.js apps and the packages they share (spec 16.2). Fails on the
# first problem. Steps 1 to 9 also run on GitHub, in the web job of the overlay (.github/ci/web.sh, D94); step 10 runs on
# GitHub only through CTRLZ_WEB_STACK_GITHUB (spec 16.3).
#
#   scripts/ci-web.sh                       steps 1 to 9, Playwright in mock mode against `next start`
#   CTRLZ_WEB_STACK=1 scripts/ci-web.sh     also builds the images and runs the stack mode (needs Docker)
#   CTRLZ_WEB_GITHUB=1 scripts/ci-web.sh    the GitHub web job only: step 1 was done by the job's own steps (a frozen install
#                                           with scripts off, then the HeroUI download alone, the one step with the token),
#                                           so step 1 checks their marker instead of installing. Refused outside GitHub Actions.
#                                           It also goes on after a failure: steps 3 to 6, 8 and 9 each run, the commands inside a step go on, steps 7 and 9
#                                           are not run when the build failed, and the end names every failed step and exits 1.
#   CTRLZ_WEB_GITHUB_PART=static|I/N      only with CTRLZ_WEB_GITHUB=1: the GitHub run split into jobs (spec 16.2). `static` is
#                                           steps 1 to 8. `I/N` is step 1, the build of step 6 (nothing built may pass between jobs, so a
#                                           part builds for itself) and part I of N of step 9: Playwright's --shard I/N of both apps,
#                                           after proving from Playwright's own lists that the N shards lose no case and share none
#                                           (scripts/ci-web-parts.mjs). Part 1 also makes the four headers.spec.ts runs with
#                                           CTRLZ_VERIFY_ORIGIN. CTRLZ_WEB_PART_REPORT names the file that gets the part's one line.
#   CTRLZ_WEB_STACK_GITHUB=flows|functional scripts/ci-web.sh
#                                           the GitHub webstack jobs only: step 10 alone, in two parts, on the job's rootless
#                                           Docker daemon, after the job's own HeroUI step (the same marker as above). Steps 2 to
#                                           9 are not run. `flows`: the images, the offline run, headers.spec.ts through Caddy, the
#                                           log scans, the 502 and healthcheck cases and the stack specs. `functional`: the images,
#                                           the whole functional project of both apps through Caddy and the scan of the web logs.
#                                           Every sub-step whose ground passed runs even after another failed, and the end names
#                                           every failed one and exits 1. Refused outside GitHub Actions and with any other switch.
#
# scripts/ci.sh does not call this yet: the orchestrator hooks it in when the frontend branch merges,
# because that file and Docker belong to the Go side's CI until then.
#
# Steps, as in spec 16.2:
#   1  pnpm install --frozen-lockfile        (HEROUI_AUTH_TOKEN is needed only on a cold cache)
#   2  generated files are current           (API types, radius, icons)
#   3  tsc --noEmit in every package
#   4  ESLint, check-css, check-rounded-field, check-linux-script
#   5  unit tests in every package
#   6  next build of both apps, one at a time
#   7  scripts/check-web-bundle.mjs          (WP5's, and its own tests; a missing script fails the step), then
#                                            tools/web-lint/check-built-uris.mjs (no data: or blob: URI in the built CSS and JS)
#   8  licences against tools/web-lint/licences.allow.txt
#   9  Playwright, mock mode: panel on 3410, admin on 3411, at most two workers
#   10 (CTRLZ_WEB_STACK=1 or the webstack jobs) images, offline run, then the full stack: Caddy run, log scans, 502,
#      healthcheck, flows. The token check of the deps image is CTRLZ_WEB_STACK=1 only: a webstack job gives no build the token.
#
# Escape hatches for working on the script itself. Either one makes the run NOT a gate run, and the
# last line says so:
#   CTRLZ_WEB_SKIP_INSTALL=1    skip step 1 (the install is already right and the machine is offline)
#   CTRLZ_WEB_SKIP_E2E=1        skip step 9
#   CTRLZ_WEB_SKIP_DEPS=1       step 10: skip 10a (the deps stage build and its token scan) and build the two images from the
#                               image named by CTRLZ_WEB_DEPS_IMAGE (default ctrlz/web-deps:ci), for a machine whose
#                               HEROUI_AUTH_TOKEN is not a CDN token. The token is then not needed either.
#                               An image without /deps-lock.sha256 is stamped with the hash of this pnpm-lock.yaml first (scripts/web-deps-stamp.sh, merge-r4-2).
#   CTRLZ_WEB_PROJECTS=a,b      step 10d: run only those Playwright projects of each app through Caddy (the full set takes about
#                               4.5 hours). Keep `functional`: headers.spec.ts, the Caddy cases, is in it. Steps 10d2, 10d3 and 10f are not affected.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
cd "$here"
# Git Bash on Windows rewrites arguments that look like paths: Docker's `-v host:/out` must reach it as is.
export MSYS_NO_PATHCONV=1
export NEXT_TELEMETRY_DISABLED=1

skipped=""
step() { printf '\n== ci-web: step %s: %s\n' "$1" "$2"; last_label=$2; }
skip() { printf 'ci-web: step %s SKIPPED: %s\n' "$1" "$2"; skipped="$skipped $1"; }
fail() { printf 'ci-web: %s\n' "$*" >&2; exit 1; }

command -v pnpm >/dev/null 2>&1 || fail "pnpm is not on the path"

# The GitHub web job keeps the token out of every lifecycle script, so it installs before this script starts. The switch is
# honoured only under GitHub Actions and only with the marker that its HeroUI step writes after it proved the download and that
# no file holds the token: it cannot stand in for an install anywhere else, and it is not a skip.
github=0
if [ "${CTRLZ_WEB_GITHUB:-0}" = 1 ]; then
  [ "${GITHUB_ACTIONS:-}" = true ] || fail "CTRLZ_WEB_GITHUB=1 is for the GitHub web job only (.github/ci/web.sh)"
  [ "${CTRLZ_WEB_STACK:-0}" != 1 ] || fail "the GitHub web job runs steps 1 to 9; step 10 needs Docker and runs in the webstack jobs"
  github=1
fi

# The webstack jobs (spec 16.3) run step 10 alone. The same rule as above: GitHub Actions only, and only after the job's HeroUI
# step wrote its marker (step 1 checks it). They take no other switch, so what a job says it ran is what ran, and no build of
# theirs can be given the install token.
stack_part="${CTRLZ_WEB_STACK_GITHUB:-}"
if [ -n "$stack_part" ]; then
  case "$stack_part" in
    flows|functional) ;;
    *) fail "CTRLZ_WEB_STACK_GITHUB is flows or functional" ;;
  esac
  [ "${GITHUB_ACTIONS:-}" = true ] || fail "CTRLZ_WEB_STACK_GITHUB is for the GitHub webstack jobs only (.github/ci/web.sh)"
  [ "$github" = 0 ] && [ "${CTRLZ_WEB_STACK:-0}" != 1 ] || fail "CTRLZ_WEB_STACK_GITHUB goes with neither CTRLZ_WEB_GITHUB nor CTRLZ_WEB_STACK"
  [ -z "${CTRLZ_WEB_SKIP_INSTALL:-}${CTRLZ_WEB_SKIP_E2E:-}${CTRLZ_WEB_SKIP_DEPS:-}${CTRLZ_WEB_PROJECTS:-}${CTRLZ_WEB_DEPS_IMAGE:-}" ] ||
    fail "CTRLZ_WEB_STACK_GITHUB takes no CTRLZ_WEB_SKIP_*, CTRLZ_WEB_PROJECTS or CTRLZ_WEB_DEPS_IMAGE"
  [ -z "${HEROUI_AUTH_TOKEN+set}" ] || fail "HEROUI_AUTH_TOKEN is in the environment: a webstack job gives it to its HeroUI step alone"
fi

# One part of the split run (the header says what each holds). It takes no other switch, so what a job says it ran is what ran.
part="${CTRLZ_WEB_GITHUB_PART:-}"
part_index=""
part_total=""
if [ -n "$part" ]; then
  [ "$github" = 1 ] || fail "CTRLZ_WEB_GITHUB_PART is for the GitHub web jobs only: it goes with CTRLZ_WEB_GITHUB=1"
  [ -z "${CTRLZ_WEB_SKIP_INSTALL:-}${CTRLZ_WEB_SKIP_E2E:-}${CTRLZ_WEB_SKIP_DEPS:-}" ] || fail "CTRLZ_WEB_GITHUB_PART takes no CTRLZ_WEB_SKIP_*"
  case "$part" in
    static) ;;
    [1-9]/[1-9])
      part_index=${part%/*}
      part_total=${part#*/}
      [ "$part_index" -le "$part_total" ] || fail "CTRLZ_WEB_GITHUB_PART names part $part_index of $part_total" ;;
    *) fail "CTRLZ_WEB_GITHUB_PART is static or I/N" ;;
  esac
fi

# The GitHub web job shows every failure one run can (the next run costs a push and a wait): steps 3 to 6, 8 and 9 each run even
# when an earlier one failed, the commands inside a step go on after one that failed, and the end names the steps that failed.
# Steps 7 and 9 read what step 6 built, so they are not run when it failed, and the summary says so. Locally nothing changes:
# run_step just calls the step, and set -e stops at the first failing command, as before.
failed=""
build_failed=0
last_label=""
nl='
'
# `cmd || soft_fail` stops the script at that command with its own status, except in the GitHub web job, where it only marks the step failed.
soft_fail() { s=$?; [ "$github" = 1 ] || exit "$s"; rc=1; }
run_step() {
  n=$1
  shift
  if [ "$github" != 1 ]; then
    "$@"
    return 0
  fi
  case "$n" in
    7|9)
      if [ "$build_failed" = 1 ]; then
        printf 'ci-web: step %s NOT RUN: step 6 (the build) failed and this step reads what it built\n' "$n"
        failed="${failed}ci-web:   step $n: not run, the build failed${nl}"
        return 0
      fi
      ;;
  esac
  # set -e is off around the call and on again inside a subshell: a failing command still ends the step, but not the script.
  set +e
  ( set -e; "$@" )
  s=$?
  set -e
  if [ "$s" != 0 ]; then
    printf 'ci-web: step %s FAILED (exit %s)\n' "$n" "$s" >&2
    failed="${failed}ci-web:   step $n: $last_label${nl}"
    [ "$n" != 6 ] || build_failed=1
  fi
  return 0
}

# The end of every run: the steps that failed, or what ran.
finish() {
  printf '\n'
  only=""
  [ -z "$stack_part" ] || only="ci-web: the webstack $stack_part part ran step 10 only: steps 2 to 9 were NOT run here (the web jobs of the same run have their verdict)"
  [ "$part" != static ] || only="ci-web: the static part ran steps 1 to 8: step 9 (the browser tests) was NOT run here"
  [ -z "$part_index" ] || only="ci-web: browser part $part ran steps 1, 6 and 9: steps 2 to 5, 7 and 8 were NOT run here (the static part of the same run has their verdict)"
  if [ -n "$failed" ]; then
    printf 'ci-web: FAILED, the steps below (the run went on after a failure, so this is all one run can show):\n%s' "$failed" >&2
    [ -z "$skipped" ] || printf 'ci-web: step(s)%s were SKIPPED as well\n' "$skipped" >&2
    [ -z "$only" ] || printf '%s\n' "$only" >&2
    exit 1
  fi
  if [ -n "$skipped" ]; then
    printf 'ci-web: passed, but step(s)%s were SKIPPED: this is not a gate run\n' "$skipped"
  elif [ -n "$only" ]; then
    printf '%s\n' "$only"
  else
    printf 'ci-web: all steps passed\n'
  fi
  exit 0
}

# --- 10: the parts of the stack run --------------------------------------------------------------------------------------
# One definition of each part of step 10 (spec 16.2, 17.4, 17.7), run two ways: in order under set -e, stopping at the first
# failure, on a machine with Docker (stack_local), and as recorded sub-steps of the webstack jobs (stack_github). The order
# is 10a to 10c, 10e, then 10d to 10f: the offline run changes the networks (e2e-offline.yml), and Compose refuses to change a
# network that has containers on it, so it runs first, on the web tier alone, and its stack goes down before the full one is up.

# Every path of step 10 reaches native programs (docker, node), and under Git Bash on Windows
# MSYS_NO_PATHCONV=1 hands them `/tmp/...` unconverted, which they resolve against the current
# drive. cygpath -m gives `C:/Users/...`, which Git Bash and the native tools both read, as
# scripts/compose-smoke.sh does for the same reason (wp12-r1-2). On Linux the path is unchanged.
host_path() { if command -v cygpath >/dev/null 2>&1; then cygpath -m "$1"; else echo "$1"; fi; }

cleanup() {
  # shellcheck disable=SC2086
  docker compose -p "$project" $files --env-file "$work/env" down -v --remove-orphans >/dev/null 2>&1 || true
  # The noop SMS driver wrote the run's login, reset and registration codes and the phone numbers here, and the invite flow of the stack run
  # wrote its token (D67: an invite is never texted), in a folder that every user may write (the worker is uid 65532). A failed step must not
  # leave them on a shared host (merge-r1-11).
  rm -rf "$work" "$here/deploy/compose/e2e-out"
}
offline_compose() {
  # shellcheck disable=SC2086
  docker compose -p "$project" -f deploy/compose/docker-compose.yml -f deploy/compose/e2e.yml -f deploy/compose/e2e-offline.yml --env-file "$work/env" "$@"
}
web_compose() {
  # shellcheck disable=SC2086
  docker compose -p "$project" $files --env-file "$work/env" "$@"
}

# What the parts share, set in the script's own shell: the work folder, the e2e project and its removal, the loopback
# lookup and the version of the images.
stack_prepare() {
  work=$(host_path "$(mktemp -d)")
  project=ctrlz-e2e
  files="-f deploy/compose/docker-compose.yml -f deploy/compose/e2e.yml -f deploy/compose/e2e-stack.yml"
  trap cleanup EXIT
  # Every Playwright run below goes through Caddy at https://<app>.localhost. Chrome resolves *.localhost itself, but the
  # request context and node:http of the test process use the system resolver, which on Windows does not (ENOTFOUND).
  # The preload answers .localhost names only, so no hosts file, certificate store or other system setting is touched.
  # The quotes are for NODE_OPTIONS, since the path may hold a space (a Windows drive path needs the third slash of a file URL). A pre-set NODE_OPTIONS is kept.
  lookup_url="file://$(host_path "$here/scripts/e2e-localhost-lookup.mjs")"
  case "$lookup_url" in file://[A-Za-z]:*) lookup_url="file:///${lookup_url#file://}" ;; esac
  NODE_OPTIONS="${NODE_OPTIONS:-} --import \"$lookup_url\""
  export NODE_OPTIONS
  # The version the logo menu shows comes from scripts/ctrlz-version.mjs (T-124): the image has no .git to ask.
  web_version="$(node scripts/ctrlz-version.mjs)"
}

# 10a. The token must be in no layer of the deps stage (spec 3.3). The tar goes to a file first so
# that the exit status of the scan is the one that counts, and only found / not found is printed.
deps_local() {
  if [ "${CTRLZ_WEB_SKIP_DEPS:-0}" = 1 ]; then
    docker image inspect "$deps_image" >/dev/null 2>&1 || fail "CTRLZ_WEB_SKIP_DEPS=1 needs the local image $deps_image (CTRLZ_WEB_DEPS_IMAGE)"
    skip 10a "CTRLZ_WEB_SKIP_DEPS=1: the deps stage was not built here, so no token scan"
    # An image that `deps-fresh` did not make (installed by hand on a machine whose token is not a CDN token) has no /deps-lock.sha256, and
    # the build stage of web.Dockerfile refuses it (merge-r3-1). Whoever sets CTRLZ_WEB_SKIP_DEPS=1 says it was installed from this
    # pnpm-lock.yaml; the script writes that down once, and never over a hash that is already there (merge-r4-2).
    CTRLZ_WEB_DEPS_IMAGE="$deps_image" sh scripts/web-deps-stamp.sh
  else
    docker build -f deploy/docker/web.Dockerfile --target deps-fresh \
      --secret id=heroui_auth_token,env=HEROUI_AUTH_TOKEN -t ctrlz/web-deps:ci .
    docker save -o "$work/deps.tar" ctrlz/web-deps:ci
    printf 'ci-web: token in the deps image layers: '
    node scripts/ci-web-token-scan.mjs HEROUI_AUTH_TOKEN < "$work/deps.tar" || fail "the install token is in a layer, or the scan could not decide"
    rm -f "$work/deps.tar"
  fi
}
# 10a in the webstack jobs. The token was used once, by the job's HeroUI step, so no build here gets it: the image is made of
# the packages that step left in the tree (web-deps.Dockerfile, whose context holds the manifests and node_modules only), with
# no secret and no build argument. No image of these jobs is saved, pushed or uploaded (spec 16.3).
deps_from_install() {
  docker build -f deploy/docker/web-deps.Dockerfile -t "$deps_image" .
}

# 10b. The two images, from the deps image, so no further CDN download happens (spec 3.4).
web_image() {
  docker build -f deploy/docker/web.Dockerfile --build-arg APP="$1" --build-arg CTRLZ_VERSION="$web_version" \
    --build-arg DEPS_STAGE="$deps_image" -t "ctrlz/web-$1:e2e" .
}

# 10c. Environment of the e2e project: the profile and the example file, a private secrets
# directory, and an output directory the worker (uid 65532) can write. The ports stay 80 and 443, because every run below asks
# https://<app>.localhost, but they are published on 127.0.0.1 alone: some hosted runners hold 127.0.0.2:443 with a process of
# their own (outbound-proxy), and a bind of 0.0.0.0:443 is then refused (run 51678379700).
stack_env() {
  { grep -hv '^#' deploy/compose/.env.example deploy/compose/profiles/small.env | grep -v '^$' \
      | grep -v '^CTRLZ_HTTP_PORT\|^CTRLZ_HTTPS_PORT\|^CTRLZ_SECRETS_DIR' ; printf 'CTRLZ_SECRETS_DIR=%s\n' "$work/secrets"
    echo "CTRLZ_HTTP_PORT=127.0.0.1:80"
    echo "CTRLZ_HTTPS_PORT=127.0.0.1:443"
    # The worker's pinned resolver (docker-compose.yml): TEST-NET-1, which answers nothing. This stack resolves no outside name.
    echo "CTRLZ_WORKER_DNS1=192.0.2.53"; } > "$work/env"
  # The secrets directory is in the env file as a host path; every compose call and the seed take that file.
  scripts/gen-secrets.sh "$work/secrets"
  rm -rf deploy/compose/e2e-out
  mkdir -p deploy/compose/e2e-out
  chmod 0777 deploy/compose/e2e-out
  # The noop SMS driver creates its file mode 0600 as uid 65532, which a non-root host user cannot read on a Linux host (Docker Desktop hides
  # it), and the stack specs and step 10f1 read the codes from it on the host. A file that exists is only appended to, so it is made here by
  # the host user, readable and writable by all, in the folder that is removed with the run (merge-r4-9).
  : > deploy/compose/e2e-out/noop.jsonl
  chmod 0666 deploy/compose/e2e-out/noop.jsonl
}

# 10e. The offline run (spec 17.4). First prove the network is closed from inside Caddy, since a
# smoke set that passes on an open network proves nothing, then run the panel's mock set again.
offline_run() {
  offline_compose up -d --wait caddy-init caddy web-panel web-admin
  # The route of Caddy is cut by a one-shot container in its network namespace (e2e-offline.yml says why the network flags are not enough).
  # "up --wait" counts a container that exited as a failure, so it is started on its own and its exit status is read.
  offline_compose up -d offline-cut
  [ "$(docker wait "$(offline_compose ps -aq offline-cut)")" = 0 ] || fail "offline-cut did not cut Caddy's route"
  if offline_compose exec -T caddy wget -q -T 5 -O /dev/null http://1.1.1.1/ 2>/dev/null; then
    fail "the offline network is not closed: Caddy reached a public address"
  fi
  (cd apps/panel && E2E_CTRLZ_VERSION="$web_version" E2E_BASE_URL=https://panel.localhost pnpm exec playwright test --project=w1280-fa-light)
}
offline_down() { offline_compose down -v --remove-orphans; }

# 10d. The full stack behind the real Caddy, and the mock set of each app over HTTPS, so `__Host-` cookies exist and Caddy's
# headers are in the path of every request. The API must be up: headers.spec.ts asks Caddy's API handle for 401 and 404 (a 502
# there would mean the handle is broken), and the PATCH, PUT and DELETE calls must reach it (gate-r4-7). The web tier alone
# answers those with Caddy's own 502, so a run without the API fails two Caddy cases (measured by the first run).

# The worker writes under /srv/ctrlz as uid 65532 and exits at its first start where Docker made those folders as root, so
# they are made first, as compose-smoke.sh makes them. `create` fetches the pinned image of caddy-init if there is none yet.
host_dirs() {
  web_compose create caddy-init
  sh scripts/compose-host-dirs.sh
}
# What a stack that did not come up looked like: the state of every service and the last lines of those that are not well. No
# user, code or invite exists yet (the seed is later), and what has the shape of a one-time password is masked as compose-smoke.sh does.
stack_state() {
  web_compose ps -a --format '{{.Service}}|{{.State}}|{{.Health}}|{{.ExitCode}}' > "$work/ps" 2>/dev/null || true
  sed 's/^/  /' "$work/ps" >&2
  # migrate-analytics is well only once it has ended with 0: one that is still retrying reads as "running", and its log is the one to see.
  for service in $(awk -F'|' '!($1 != "migrate-analytics" && $2 == "running" && ($3 == "healthy" || $3 == "")) && !($2 == "exited" && $4 == "0") {print $1}' "$work/ps"); do
    web_compose logs --no-color --no-log-prefix --tail 20 "$service" 2>&1 | sed -E 's/[A-Z2-7]{24}/<masked>/g' | cut -c1-300 | sed "s/^/  $service: /" >&2 || true
  done
}
# migrate-analytics is a one-shot that no service waits for, and `up --wait` counts a container that has exited, with 0 too, as a
# failure unless another service waits for its completion: inside the waited set it fails a healthy start whenever it ends before
# Compose first looks at it (host-compose.sh leaves it out for the same reason). So the stack is waited for without it, it is started
# after, and its end is waited for here, since the specs need the analytics tables.
stack_up() {
  { web_compose up -d --wait --scale migrate-analytics=0 && web_compose up -d --no-deps migrate-analytics && analytics_done; } ||
    { stack_state; return 1; }
}
# `restart: on-failure` starts a failed run again, so a migration that keeps failing never ends with 0 and meets the bound (four
# minutes, as wait_exit0 of compose-smoke.sh). It is called in a && list, where set -e is off: every failure returns by itself.
analytics_done() {
  cid=$(web_compose ps -a -q migrate-analytics) || return 1
  [ -n "$cid" ] || { printf 'ci-web: there is no container of migrate-analytics\n' >&2; return 1; }
  for _ in $(seq 1 120); do
    [ "$(docker inspect -f '{{.State.Status}} {{.State.ExitCode}}' "$cid" 2>/dev/null)" != 'exited 0' ] || return 0
    sleep 2
  done
  printf 'ci-web: migrate-analytics did not end with status 0 in time\n' >&2
  return 1
}
# headers.spec.ts reads the matcher that Next compiled into the build. These jobs build the apps in their images only, so the file is
# taken out of the container that serves the cases: it is the build under test, and no other one can be read in its place.
compiled_matcher() {
  mkdir -p "apps/$1/.next/server"
  web_compose cp "web-$1:/app/apps/$1/.next/server/functions-config-manifest.json" "apps/$1/.next/server/"
}
# The cases that need a server with an environment of its own (a wrong CTRLZ_VERIFY_ORIGIN, no CTRLZ_LAB) start it from the image under
# test: these jobs have no build outside the images, so `next start` finds none.
through_caddy() {
  app=$1
  shift
  (cd "apps/$app" && E2E_CTRLZ_VERSION="$web_version" E2E_STANDALONE_IMAGE="ctrlz/web-$app:e2e" E2E_BASE_URL="https://$app.localhost" pnpm exec playwright test "$@")
}

# 10d1. No web container line holds a request URI (R21, spec 15.6, merge-r2-5). headers.spec.ts sends a body over the cap with
# `?next=CANARYTOKEN` in the query: the edge must answer it, and if it ever reached Next the canary would be in Next's own
# "Request body exceeded" line, which prints the whole request target. It also catches a target that is not origin-form
# (`GET *`, `x:*?t=CANARYTOKEN`: a TypeError that names the input) and a body cut in the middle (an aborted or reset body),
# the other ways an anonymous client could make Next write a block per request (merge-r3-4, merge-r3-6). The one deliberate cut body
# of the suite (the stalled POST) runs in 10d1b, after this scan, because Next does log that one (merge-r4-1).
# The logs go to a private file first, so that a failed `docker compose logs` or an empty log is a failure and not "nothing found" (merge-r4-8).
# Next prints its start line, so a log with no line at all means the scan read nothing.
web_log_scan() {
  (umask 077; : > "$work/web.log")
  web_compose logs --no-color --no-log-prefix web-panel web-admin > "$work/web.log" 2>&1 || fail "10d1: could not read the logs of the web containers"
  [ -s "$work/web.log" ] || fail "10d1: the logs of the web containers are empty, so the scan would prove nothing"
  leak='CANARYTOKEN|Request body exceeded|Invalid URL|ECONNRESET|aborted'
  if grep -Eq "$leak" "$work/web.log"; then
    grep -E "$leak" "$work/web.log" | cut -c1-200 | head -5
    fail "a web container logged a request that the edge should have refused (a body over the cap, a target that is not origin-form, or a request URI)"
  fi
  rm -f "$work/web.log"
}

# 10d1b. A body that is announced and never finished is ended by Caddy's read deadline (merge-r3-5). Caddy passes on what it had read and
# aborts, so Next logs one aborted-body block for it; that is why the case is not part of the run above (E2E_STALLED_POST=1 enables it).
stalled_post() {
  app=$1
  (cd "apps/$app" && E2E_STALLED_POST=1 E2E_BASE_URL="https://$app.localhost" pnpm exec playwright test headers.spec.ts --project=functional -g "never finished")
}

# 10d2. Caddy's own 502 or 504 carries the headers while the web upstream is down (merge item A13). Only this
# run can stop the upstream, so it says so with E2E_UPSTREAM_STOPPED=1 and runs that one case; the others of
# the file expect no error status and have run above, with the upstream up.
upstream_stopped() {
  app=$1
  (cd "apps/$app" && E2E_UPSTREAM_STOPPED=1 E2E_BASE_URL="https://$app.localhost" pnpm exec playwright test headers.spec.ts --project=functional -g "own 502 or 504")
}
web_back() { web_compose up -d --wait web-panel web-admin; }

# 10d3. A web container whose proxy is broken must report unhealthy (merge item A14). A wrong
# CTRLZ_VERIFY_ORIGIN makes the panel answer 500 to every page while its process stays up and /logo.png stays 200,
# so only a healthcheck that asks for a page sees it. e2e.yml passes the variable on; every other run leaves it empty.
broken_proxy() {
  CTRLZ_VERIFY_ORIGIN='https://not-a-verify-host.example' web_compose up -d --force-recreate --no-deps web-panel
  panel_cid=$(web_compose ps -q web-panel)
  health=starting
  for _ in $(seq 1 60); do
    health=$(docker inspect -f '{{.State.Health.Status}}' "$panel_cid")
    [ "$health" = starting ] || break
    sleep 5
  done
  [ "$health" = unhealthy ] || fail "web-panel with a wrong CTRLZ_VERIFY_ORIGIN is $health, not unhealthy: its healthcheck does not ask for a page"
}
web_fixed() { web_compose up -d --wait --force-recreate --no-deps web-panel; }

# 10f. The flow tests of spec 17.7 on the same stack: the seed, then the panel's and the admin's `*.stack.spec.ts`.
# The seed is not repeatable (it bootstraps the first admin), so it runs once per stack.
seed_stack() {
  node scripts/e2e-seed.mjs --env-file "$work/env" --out "$work/seed" > /dev/null
}
stack_specs() {
  app=$1
  E2E_SEED_FILE="$work/seed/seed.json"
  E2E_PHONE=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).user.phone)' "$E2E_SEED_FILE")
  E2E_PASSWORD=$(node -e 'process.stdout.write(JSON.parse(require("fs").readFileSync(process.argv[1], "utf8")).user.password)' "$E2E_SEED_FILE")
  # The admin stack spec moves the TOTP stamp of its session back through the stack's Postgres (D88: a two hour window cannot be waited out).
  export E2E_SEED_FILE E2E_PHONE E2E_PASSWORD
  export E2E_COMPOSE_ENV="$work/env"
  (cd "apps/$app" && E2E_MODE=stack pnpm exec playwright test)
}

# 10f1. The real sign-ins above sent passwords, TOTP codes, SMS codes and cookies through Caddy and Next, and the flows sent a share
# link's token in a path and an API token as a bearer. None of them may be in a log of the front tier (merge-r3-10). The values are
# the ones the seed made, the codes the noop driver recorded, and what the stack run wrote: the invite, share and API tokens and the
# secrets of the admins its specs made (scripts/ci-web-leak-patterns.mjs). They go to grep through private files and only a count per
# container is printed, so a leak is not copied into the CI log. A log that cannot be read, or is empty, fails the step: a scan of
# nothing is not a pass (merge-r4-8).
front_log_scan() {
  E2E_SEED_FILE="$work/seed/seed.json"
  (umask 077; : > "$work/leak-fixed"; : > "$work/leak-regex"; : > "$work/front.log")
  node scripts/ci-web-leak-patterns.mjs "$E2E_SEED_FILE" deploy/compose/e2e-out/noop.jsonl "$work/leak-fixed" "$work/leak-regex" deploy/compose/e2e-out/invite-tokens.txt deploy/compose/e2e-out/bearer-tokens.txt deploy/compose/e2e-out/admin-secrets.txt || fail "10f1: the patterns of the scan could not be made"
  for service in caddy web-panel web-admin; do
    web_compose logs --no-color --no-log-prefix "$service" > "$work/front.log" 2>&1 || fail "10f1: could not read the log of $service"
    [ -s "$work/front.log" ] || fail "10f1: the log of $service is empty, so the scan would prove nothing"
    hits=$(grep -c -F -f "$work/leak-fixed" "$work/front.log" || true)
    codes=0
    if [ -s "$work/leak-regex" ]; then codes=$(grep -c -E -f "$work/leak-regex" "$work/front.log" || true); fi
    [ "$hits" = 0 ] && [ "$codes" = 0 ] || fail "the log of $service holds $hits line(s) with a seeded phone, password, TOTP secret, a token of the run, an Authorization or a Cookie and $codes line(s) with an SMS code after the real sign-in flows"
  done
  rm -f "$work/leak-fixed" "$work/leak-regex" "$work/front.log"
  rm -rf deploy/compose/e2e-out
}

# --- 10: the two ways ----------------------------------------------------------------------------------------------------
# On a machine with Docker: in order, stopping at the first failure (set -e).
stack_local() {
  step 10 "stack: images, Caddy, stack mode and the offline run"
  # Everything below needs Docker, which the auth review's CI owned while the frontend was built.
  # First run: P1 web merge (the Caddy run, the flow tests and the offline run). Spec 17.4 and 17.7 say what each part proves.
  command -v docker >/dev/null 2>&1 || fail "CTRLZ_WEB_STACK=1 needs Docker"
  deps_image="${CTRLZ_WEB_DEPS_IMAGE:-ctrlz/web-deps:ci}"
  if [ "${CTRLZ_WEB_SKIP_DEPS:-0}" != 1 ]; then
    [ -n "${HEROUI_AUTH_TOKEN:-}" ] || fail "CTRLZ_WEB_STACK=1 needs the install token in the environment (a CI/CD token, spec 3.3)"
    # HeroUI's CDN validates the token as a UUID (measured 2026-11-23: a value with one character too many gets a 400
    # "Invalid request body" from the challenge call, and the postinstall then fails with an unreadable "[object Object]").
    # Said now, by length only and never with the value, instead of after a two-minute install.
    [ "${#HEROUI_AUTH_TOKEN}" = 36 ] || fail "HEROUI_AUTH_TOKEN is ${#HEROUI_AUTH_TOKEN} characters, not the 36 of a UUID: the CDN refuses it (Invalid request body) and the deps stage fails"
  fi
  [ -f deploy/docker/web.Dockerfile ] || fail "deploy/docker/web.Dockerfile (WP5, spec 3.2) is not in this tree"

  # The image the e2e stack and gen-secrets.sh need is built by scripts/ci.sh (docker build of
  # deploy/docker/Dockerfile), not here. Said now, instead of as a failure in the middle of 10c.
  image="${CTRLZ_IMAGE:-ctrlz/panel:dev}"
  docker image inspect "$image" >/dev/null 2>&1 || fail "the image $image is not built: run  docker build -f deploy/docker/Dockerfile -t $image .  first (scripts/ci.sh does), then CTRLZ_WEB_STACK=1 scripts/ci-web.sh again"

  stack_prepare
  deps_local
  for app in panel admin; do web_image "$app"; done
  stack_env
  offline_run
  offline_down
  host_dirs
  stack_up
  # Every project of both apps runs through Caddy by default, which takes hours on a busy host (merge-r1-23). The switch
  # names fewer (CTRLZ_WEB_PROJECTS=functional, a comma list), and the run is then not a gate run.
  projects=""
  if [ -n "${CTRLZ_WEB_PROJECTS:-}" ]; then
    for name in $(printf '%s' "$CTRLZ_WEB_PROJECTS" | tr ',' ' '); do projects="$projects --project=$name"; done
    skip 10d "CTRLZ_WEB_PROJECTS=$CTRLZ_WEB_PROJECTS: only those Playwright projects ran through Caddy"
  fi
  for app in panel admin; do
    # shellcheck disable=SC2086
    through_caddy "$app" $projects
  done
  web_log_scan
  for app in panel admin; do stalled_post "$app"; done
  web_compose stop web-panel web-admin
  for app in panel admin; do upstream_stopped "$app"; done
  web_back
  broken_proxy
  web_fixed
  seed_stack
  for app in panel admin; do stack_specs "$app"; done
  front_log_scan
}

# The Panel image, which gen-secrets.sh and the stack run: the job builds it before this script, as scripts/ci.sh does locally.
panel_image() {
  docker image inspect "$image" >/dev/null 2>&1 || fail "the image $image is not built: the job builds it from deploy/docker/Dockerfile before this script"
}

# One sub-step of a webstack job: it runs in a subshell under set -e, so a failure ends that sub-step and not the job, and the
# end names it. One whose ground did not pass is not run, says what it needed, and counts as failed.
passed=" "
sub() { # NAME "GROUNDS" COMMAND...
  name=$1
  grounds=$2
  shift 2
  for ground in $grounds; do
    case "$passed" in
      *" $ground "*) ;;
      *)
        printf 'ci-web: %s NOT RUN: it needs %s, which did not pass\n' "$name" "$ground"
        failed="${failed}ci-web:   $name: not run, it needs $ground${nl}"
        return 0
        ;;
    esac
  done
  printf '\n== ci-web: sub-step %s\n' "$name"
  set +e
  ( set -e; "$@" )
  s=$?
  set -e
  if [ "$s" = 0 ]; then
    passed="$passed$name "
  else
    printf 'ci-web: %s FAILED (exit %s)\n' "$name" "$s" >&2
    failed="${failed}ci-web:   $name${nl}"
  fi
}

# The job bounds this script a few minutes under its own timeout (.github/ci/web.sh, `timeout`): GitHub ends a job that reaches
# timeout-minutes as "cancelled", which names no sub-step and reads like a run that a newer push replaced. The TERM of the bound
# ends it here as a failure that says where it was; the EXIT trap of stack_prepare then takes the stack down.
stack_cut() {
  trap '' TERM
  printf '\nci-web: FAILED: the time bound of the job was reached during sub-step %s\n' "${name:-(none)}" >&2
  printf 'ci-web: passed before it:%s\n' "$passed" >&2
  [ -z "$failed" ] || printf 'ci-web: failed or not run before it:\n%s' "$failed" >&2
  exit 1
}

# The webstack jobs (spec 16.3). flows: 10a to 10c, 10e, headers.spec.ts of both apps through Caddy, 10d1 to 10d3, 10f and
# 10f1. functional: 10a to 10c, the whole functional project of both apps through Caddy, and 10d1. Never through Caddy here:
# the viewport and locale projects, except the panel's w1280-fa-light of 10e; the job web runs them against `next start`.
stack_github() {
  step 10 "stack: the $stack_part part, on the job's rootless Docker daemon"
  command -v docker >/dev/null 2>&1 || fail "the webstack jobs need Docker"
  image="${CTRLZ_IMAGE:-ctrlz/panel:dev}"
  deps_image=ctrlz/web-deps:ci
  stack_prepare
  trap stack_cut TERM
  sub 10-panel-image "" panel_image
  sub 10a "" deps_from_install
  sub 10b-panel 10a web_image panel
  sub 10b-admin 10a web_image admin
  sub 10c 10-panel-image stack_env
  built="10b-panel 10b-admin 10c"
  if [ "$stack_part" = flows ]; then
    sub 10e "$built" offline_run
    sub 10e-down 10c offline_down
  fi
  sub 10d-dirs 10c host_dirs
  sub 10d-up "$built 10d-dirs" stack_up
  for app in panel admin; do
    sub "10d-matcher-$app" 10d-up compiled_matcher "$app"
    if [ "$stack_part" = flows ]; then
      sub "10d-headers-$app" "10d-matcher-$app" through_caddy "$app" headers.spec.ts --project=functional
    else
      sub "10d-functional-$app" "10d-matcher-$app" through_caddy "$app" --project=functional
    fi
  done
  sub 10d1 10d-up web_log_scan
  [ "$stack_part" = flows ] || return 0
  for app in panel admin; do sub "10d1b-$app" 10d-up stalled_post "$app"; done
  # The containers that 10d2 stops and 10d3 breaks are put back whatever those cases said, so that 10f runs on a whole stack.
  sub 10d2-stop 10d-up web_compose stop web-panel web-admin
  for app in panel admin; do sub "10d2-$app" 10d2-stop upstream_stopped "$app"; done
  sub 10d2-back 10d-up web_back
  sub 10d3 10d-up broken_proxy
  sub 10d3-back 10d-up web_fixed
  sub 10f-seed 10d-up seed_stack
  for app in panel admin; do sub "10f-$app" 10f-seed stack_specs "$app"; done
  sub 10f1 10f-seed front_log_scan
}

# --- 1 ---------------------------------------------------------------------
step 1 "pnpm install --frozen-lockfile"
if [ "${CTRLZ_WEB_SKIP_INSTALL:-0}" = 1 ]; then
  skip 1 "CTRLZ_WEB_SKIP_INSTALL=1"
elif [ "$github" = 1 ] || [ -n "$stack_part" ]; then
  marker="${RUNNER_TEMP:?}/ctrlz-web/installed"
  [ -f "$marker" ] || fail "step 1: the install steps of the GitHub job did not finish (no $marker)"
  printf 'ci-web: step 1 done by the GitHub job: %s\n' "$(cat "$marker")"
else
  # Never --force, never a deleted node_modules, never a cleared store: HeroUI's postinstall has a
  # daily download limit (spec 3.3). On an install that is already right this changes nothing.
  pnpm install --frozen-lockfile
fi

# A webstack job runs step 10 alone; the web jobs of the same run have the verdict of steps 2 to 9.
if [ -n "$stack_part" ]; then
  stack_github
  finish
fi

# A browser part (CTRLZ_WEB_GITHUB_PART=I/N) runs steps 1, 6 and 9 alone: the static part of the same run has the verdict of the others.
if [ -z "$part_index" ]; then
  # --- 2 ---------------------------------------------------------------------
  step 2 "generated files are current"
  # A generator that changes a byte of what is on disk fails the step, committed or not: the files
  # are hashed before and after. (`git diff --exit-code` says the same once the result is committed,
  # and says nothing useful about a tree that is dirty for other reasons.)
  generated_hash() {
    {
      find packages/api-client/src/generated -type f 2>/dev/null
      echo packages/ui/styles/radius.generated.css
      # The icons are src/generated/**/*.tsx and registry.ts; build:check below stays a second guard.
      find packages/icons/src/generated -type f 2>/dev/null
      # The docs package writes its tables from content/: a stale commit must fail here, before the checks that compare the files with themselves.
      find packages/docs/src/generated -type f 2>/dev/null
    } | sort | while read -r f; do [ -f "$f" ] && cat "$f"; done | cksum
  }
  before=$(generated_hash)
  pnpm -r gen
  node packages/ui/scripts/gen-radius.mjs
  pnpm --filter @ctrlz/icons build:check
  after=$(generated_hash)
  [ "$before" = "$after" ] || fail "a generator changed a file: run it and commit the result (pnpm -r gen; node packages/ui/scripts/gen-radius.mjs)"

  # --- 3 ---------------------------------------------------------------------
  step 3 "tsc --noEmit"
  step3_body() {
    rc=0
    if [ "$github" = 1 ]; then
      # Every package is checked, and the output is read for TS errors as well as the status, so a pnpm that exits 0 after a
      # failed package under --no-bail still fails the step.
      tsclog="${RUNNER_TEMP:?}/ctrlz-web/tsc.log"
      pnpm -r --no-bail exec tsc --noEmit > "$tsclog" 2>&1 || rc=1
      cat "$tsclog"
      if grep -q 'error TS' "$tsclog"; then rc=1; fi
    else
      pnpm -r exec tsc --noEmit
    fi
    [ "$rc" = 0 ]
  }
  run_step 3 step3_body

  # --- 4 ---------------------------------------------------------------------
  step 4 "eslint, check-css, check-rounded-field, check-linux-script"
  step4_body() {
    rc=0
    pnpm eslint . || soft_fail
    node tools/web-lint/check-css.mjs || soft_fail
    node tools/web-lint/check-rounded-field.mjs || soft_fail
    # Before step 6, whose panel build rewrites the served script and its hash from the source.
    node tools/web-lint/check-linux-script.mjs || soft_fail
    [ "$rc" = 0 ]
  }
  run_step 4 step4_body

  # --- 5 ---------------------------------------------------------------------
  step 5 "unit tests"
  step5_body() {
    # --no-sort: in topological order pnpm leaves out every package that depends on a failed one, so a red test of packages/ui hid
    # whatever the docs and the two apps had to say, and it took a second run of the job to hear it.
    if [ "$github" = 1 ]; then pnpm -r --no-sort --no-bail test; else pnpm -r test; fi
  }
  run_step 5 step5_body
fi

# --- 6 ---------------------------------------------------------------------
step 6 "next build, one app at a time"
step6_body() {
  if [ "$github" = 1 ]; then
    pnpm --no-bail --filter "./apps/*" --workspace-concurrency=1 build
  else
    pnpm --filter "./apps/*" --workspace-concurrency=1 build
  fi
}
run_step 6 step6_body

if [ -z "$part_index" ]; then
  # --- 7 ---------------------------------------------------------------------
  step 7 "bundle check"
  step7_body() {
    # No existence test: a missing or renamed script must fail here (node: cannot find module, and set -e stops),
    # never skip the gate and still exit 0 (wp5-r20-1). Only a CTRLZ_WEB_SKIP_* variable may turn a step off.
    # (The GitHub web job does not run this body when the build of step 6 failed, run_step says so: there is nothing built to read.)
    rc=0
    node scripts/check-web-bundle.mjs || soft_fail
    # The gate's own tests. `pnpm -r test` runs them too, but tools/web-lint's script passes with no test files
    # (--passWithNoTests), so a move of that folder would end them silently. Named here, vitest fails when none match.
    (cd tools/web-lint && pnpm exec vitest run test/check-web-bundle) || soft_fail
    # The CSP has no data: or blob: in img-src and font-src, and the guard of 17.2 sees a refusal only in a state that a test renders, so what shipped is
    # read for such a URI (gate-r13-2). Same rule as above: no condition, so a missing script fails the step.
    node tools/web-lint/check-built-uris.mjs || soft_fail
    (cd tools/web-lint && pnpm exec vitest run test/check-built-uris) || soft_fail
    [ "$rc" = 0 ]
  }
  run_step 7 step7_body

  # --- 8 ---------------------------------------------------------------------
  step 8 "licences"
  step8_body() {
    node tools/web-lint/check-licences.mjs
  }
  run_step 8 step8_body
fi

# --- 9 ---------------------------------------------------------------------
step 9 "Playwright, mock mode"
# Playwright starts `next start` itself (E2E_START_SERVER=1, packages/ui/src/testing/config.ts) on 3410 and 3411 and stops it when
# the run ends, so no server is left behind. The browser is the installed Chrome: `playwright install` is never run (it downloads
# from a CDN).

# The two apps side by side, on the runner only: nothing else runs there, and each has its own port and its own two browsers. One
# after the other they took 2 h 11 min of the job (run 51341246007: panel 1.4 h, admin 45 min). The admin's output goes to a file
# and is printed whole after the panel's, so the two lists do not mix. Both always end, and each keeps its own status. $1 is the
# shard I/N of a browser part (empty: every case), $2 and $3 the files of the part reporter for the panel and for the admin
# (empty: no reporter).
both_apps() {
  admin_log=$(mktemp)
  printf 'ci-web: %s\n' "playwright, apps/panel and apps/admin side by side (the admin's list follows the panel's)"
  (cd apps/admin && E2E_PART_REPORT="$3" E2E_START_SERVER=1 pnpm exec playwright test ${1:+--shard="$1"}) >"$admin_log" 2>&1 &
  admin_pid=$!
  (cd apps/panel && E2E_PART_REPORT="$2" E2E_START_SERVER=1 pnpm exec playwright test ${1:+--shard="$1"}) || soft_fail
  admin_status=0
  wait "$admin_pid" || admin_status=$?
  printf 'ci-web: %s\n' "playwright, apps/admin"
  cat "$admin_log"
  rm -f "$admin_log"
  [ "$admin_status" = 0 ] || { printf 'ci-web: playwright, apps/admin failed (exit %s)\n' "$admin_status" >&2; rc=1; }
}
# Spec 15.3 and p4-nodes 10.3: with CTRLZ_VERIFY_ORIGIN set to one origin, and to two (the zone and the previous zone
# of a transition, a comma list), the panel's connect-src has exactly those extra sources and the admin's has none. The server and the test process both read the variable (Playwright hands its
# environment to `next start`), so this run is the only one that proves the server reads it at run time.
verify_origin_runs() {
  for app in panel admin; do
    for origin in 'https://*.verify.dns.example.test' 'https://*.verify.dns.example.test,https://*.verify.dns.old.example.test'; do
      printf 'ci-web: %s\n' "playwright, apps/$app, headers with CTRLZ_VERIFY_ORIGIN"
      (cd "apps/$app" && CTRLZ_VERIFY_ORIGIN="$origin" E2E_START_SERVER=1 pnpm exec playwright test headers.spec.ts --project=functional) || soft_fail
      reruns=$((reruns + 1))
    done
  done
}
# One list of apps/$1 as Playwright takes it, into the file $2: the whole suite, or with $3 one shard of it. A list starts no
# server and no browser.
list_cases() {
  (cd "apps/$1" && E2E_PART_REPORT="$2" pnpm exec playwright test --list ${3:+--shard="$3"}) >"$2.log" 2>&1 ||
    { cat "$2.log" >&2; printf 'ci-web: the list of apps/%s failed\n' "$1" >&2; return 1; }
}
# A browser part: prove from those lists that the N shards of each app lose no case and share none, run this part's shard of both
# apps, hold what ran against the list of the shard, and write the part's one line. It is called in a || list, where set -e is off:
# every command that matters returns by itself.
step9_part() {
  parts_dir="${RUNNER_TEMP:?}/ctrlz-web/parts"
  rm -rf "$parts_dir"
  mkdir -p "$parts_dir" || return 1
  for app in panel admin; do
    list_cases "$app" "$parts_dir/$app.full.json" "" || return 1
    k=1
    while [ "$k" -le "$part_total" ]; do
      list_cases "$app" "$parts_dir/$app.$k.json" "$k/$part_total" || return 1
      k=$((k + 1))
    done
    node scripts/ci-web-parts.mjs prove "$parts_dir" "$app" "$part_index" "$part_total" || return 1
  done
  both_apps "$part" "$parts_dir/panel.run.json" "$parts_dir/admin.run.json"
  for app in panel admin; do
    node scripts/ci-web-parts.mjs ran "$parts_dir" "$app" "$part_index" || return 1
  done
  if [ "$part_index" = 1 ]; then verify_origin_runs; fi
  node scripts/ci-web-parts.mjs report "$parts_dir" "$part_index" "$part_total" "$reruns" >"$parts_dir/line" || return 1
  cat "$parts_dir/line"
  if [ -n "${CTRLZ_WEB_PART_REPORT:-}" ]; then cp "$parts_dir/line" "$CTRLZ_WEB_PART_REPORT" || return 1; fi
}
step9_body() {
  rc=0
  reruns=0
  if [ -n "$part_index" ]; then
    step9_part || rc=1
  elif [ "$github" = 1 ]; then
    both_apps "" "" ""
    verify_origin_runs
  else
    for app in panel admin; do
      printf 'ci-web: %s\n' "playwright, apps/$app"
      (cd "apps/$app" && E2E_START_SERVER=1 pnpm exec playwright test) || soft_fail
    done
    verify_origin_runs
  fi
  [ "$rc" = 0 ]
}
if [ "${CTRLZ_WEB_SKIP_E2E:-0}" = 1 ]; then
  skip 9 "CTRLZ_WEB_SKIP_E2E=1"
elif [ "$part" = static ]; then
  printf 'ci-web: step 9 is not part of the static part (CTRLZ_WEB_GITHUB_PART=static)\n'
else
  run_step 9 step9_body
fi

# --- 10 --------------------------------------------------------------------
if [ "${CTRLZ_WEB_STACK:-0}" = 1 ]; then
  stack_local
fi

finish

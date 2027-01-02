#!/bin/sh
# The hand-over of the two real dashboards from the job web-images to the job vmlab (vmlab.yml; p6-ops 11.6, p1-frontend 16.3).
# The images hold compiled HeroUI Pro code, and an artifact of a public repository can be read by any account, so what passes
# between the jobs is sealed to a key that one job makes for one run:
#
#   key     (vmlab, before anything else) proves this job was not handed the install token, makes a GnuPG key pair in memory,
#           and writes the public half to vmlab-web-key/ for upload. real=0|1 on $GITHUB_OUTPUT. When this runner cannot hold
#           the lab it writes the marker vmlab-web-key/not-run in its place (no_key=1), which ends the wait of seal.
#   seal    (web-images, after web.sh lab-images) copies the saved images, waits for that public key, and writes the images
#           encrypted to it to vmlab-web-sealed/ for upload.
#   fetch   (vmlab) waits for the sealed file, decrypts it, destroys the key, loads the two images, and cuts slices of their
#           code for the sweep of the logs (vmlab.sh). The key is gone before the first line of tree code runs in this job.
#
# Only this file runs in the job vmlab before the key is destroyed. Both waits read the run's own artifacts and jobs through
# gh api with the run's read-only token (GH_TOKEN); no other action than upload-artifact is used.
#
# Nothing of the images, of their manifest or of the file `about` is ever printed: a tree can write those strings, and the
# runner reads workflow commands in a step's output. A refusal names the field only.
#
# The bounds, nested (ci/github/labweb.test.mjs adds them up):
#   web-images   timeout-minutes 75  >= 5 to lock and install + 31 for web-images.sh (web.sh lab-images, 1800 s and the kill)
#                                       + seal_minutes 15 for the key + 5 to save, seal and upload
#   vmlab        fetch_minutes 90    >  the 75 of web-images, the job word and a wait in GitHub's queue
#   vmlab        timeout-minutes 350 - 90 = 260 for the lab itself
# One look every look_seconds, and the jobs of the run on every fourth look only: about 150 calls an hour for one job, and
# GitHub allows the run's token 1,000 an hour for one repository.
set -eu

here=$(cd "$(dirname "$0")/../.." && pwd)
tmp="${RUNNER_TEMP:-${TMPDIR:-/tmp}}"
ws="${GITHUB_WORKSPACE:-$here}"
opt=/opt/ctrlz-web
web_user=ctrlzweb
shm=/dev/shm
kvm=/dev/kvm
meminfo=/proc/meminfo
min_bytes=52428800
max_bytes=2147483648
max_sealed=1073741824
look_seconds=30
seal_minutes=15
fetch_minutes=90
token_name=HEROUI_AUTH_TOKEN
images="ctrlz/web-panel:lab ctrlz/web-admin:lab"
# The marker that `key` writes when a scenario that wants the real images will not run (vmlab.sh reads it), and the slices of
# the web build that the sweep searches the logs for.
not_run_mark="$tmp/vmlab-web.not-run"
needles="$tmp/vmlab-web.needles"

fail() { printf '%s\n' "$*" >&2; exit 1; }
rerun="a re-run cannot hand images over (the artifacts of the first attempt stay); start a new run"
output() { echo "$1"; echo "$1" >>"${GITHUB_OUTPUT:-/dev/null}"; }
note() { printf '%s\n' "$*" >>"${GITHUB_STEP_SUMMARY:-/dev/null}"; }
first_attempt() { [ "${GITHUB_RUN_ATTEMPT:-}" = 1 ] || fail "$1: $rerun"; }
g() { g_home=$1; shift; gpg --batch --no-options --homedir "$g_home" "$@"; }
new_dir() { rm -rf -- "$1" && mkdir -m 0700 -- "$1" || fail "$2: a folder could not be made anew"; }
only_file() { [ "$(find "$1" -mindepth 1)" = "$1/$2" ] && [ -f "$1/$2" ] && [ ! -L "$1/$2" ]; }

# Ends every helper that gpg started for the homedir $1, and waits until the agent is gone: it holds the private key in memory.
kill_agents() {
  gpgconf --homedir "$1" --kill all >/dev/null 2>&1 || return 1
  k_n=0
  while :; do
    k_ps=$(ps -ef) || return 1
    case "$k_ps" in *"gpg-agent --homedir $1 "*) ;; *) return 0 ;; esac
    k_n=$((k_n + 1))
    [ "$k_n" -le 10 ] || return 1
    sleep 1
  done
}

# ---- was this job handed the install token? ---------------------------------------------------------------------------
# GitHub's documentation words the reach of a secret per workflow, and the job vmlab runs the tree's code as root, where a
# token in the runner worker's memory could be read. The worker's own diagnostic log holds the job it was sent, with every
# value masked, so it is asked. A file is such a log only if it holds the job message of this run: the token that every job
# receives, as the key of a variable, and the run id. An empty file, one that the runner's image brought or one not yet
# written answers nothing, and "no name in it" would be no answer. So both phases ask for that log, in every scenario:
# `key` refuses the token's name in any log of a worker, and `seal` (a job that does hold the token) must find it as the key
# of a variable in the log of its own job, or the question would prove nothing. Neither prints a line of a log.
job_key='"system\.github\.token"[[:space:]]*:'
worker_logs() {
  {
    # The runner's own user's processes only: a process of another user could name a folder with a log planted in it.
    ps -u "$(id -u)" -o args= 2>/dev/null | sed -n 's|^\(/[^ ]*\)/bin/Runner\.Worker\( .*\)\{0,1\}$|\1/_diag|p' || true
    printf '%s\n' "$HOME"/runners/*/_diag "$HOME"/actions-runner/_diag "$HOME"/actions-runner/*/_diag
  } | sort -u | while IFS= read -r dir; do
    for f in "$dir"/Worker_*.log; do
      if [ -f "$f" ]; then printf '%s\n' "$f"; fi
    done
  done
}
holds() { # FILE PATTERN WORDS_WHEN_UNREADABLE: 0 when the file holds the pattern, 1 when it does not
  h_st=0
  grep -q -e "$2" "$1" || h_st=$?
  case $h_st in 0 | 1) return "$h_st" ;; *) fail "$3" ;; esac
}
any_holds() { # PATTERN WORDS_WHEN_UNREADABLE FILE...: 0 when one of the files holds the pattern
  a_pattern=$1 a_words=$2
  shift 2
  for f in "$@"; do
    if holds "$f" "$a_pattern" "$a_words"; then return 0; fi
  done
  return 1
}
# all_logs: every log of a worker that this machine shows. job_logs: those among them that hold the job message of this run.
read_logs() { # WORDS_WHEN_UNREADABLE
  all_logs=$(worker_logs)
  job_logs=""
  for f in $all_logs; do
    if holds "$f" "$job_key" "$1" && holds "$f" "\"$GITHUB_RUN_ID\"" "$1"; then job_logs="$job_logs $f"; fi
  done
}

# ---- the two waits ----------------------------------------------------------------------------------------------------
api() { # PATH FILE: one read of the API; last_http keeps its status for the message of a wait that ends at its bound
  if gh api "$1" >"$2" 2>"$d/gh.err"; then last_http=200; return 0; fi
  last_http=$(sed -n 's/.*HTTP \([0-9][0-9][0-9]\).*/\1/p' "$d/gh.err" | head -n 1)
  [ -n "$last_http" ] || last_http=none
  return 1
}
# Only the jobs of this attempt. Their names are their ids (check-tree.mjs holds that).
read_partner() { # JOB
  api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/attempts/$GITHUB_RUN_ATTEMPT/jobs?per_page=100" "$d/jobs.json" || return 0
  row=$(jq -r --arg n "$1" '[.jobs[] | select(.name == $n)] | if length == 1 then .[0] | "\(.status) \(.conclusion // "none")" else "absent none" end' "$d/jobs.json" 2>/dev/null) || return 0
  row=$(printf '%s' "$row" | tr -cd 'a-z_ ')
  partner_state=${row%% *}
  if [ "$partner_state" = completed ]; then partner_end=${row#* }; fi
}
# wait_for PHASE ARTIFACT PARTNER MINUTES. 0: art_id and art_digest name the one artifact. 10: the partner succeeded and gave
# none. 11: it ended otherwise (partner_end). 12: the bound. An error of the API counts as "not yet". Exactly one artifact of
# the name, of this run and not expired, is taken; two are a failure and never a choice.
wait_for() {
  w_phase=$1 w_name=$2 w_partner=$3
  w_end=$(($(date +%s) + $4 * 60))
  w_look=0 w_after=0 partner_state=unknown partner_end="" last_http=none
  while :; do
    # The jobs first: a partner that is seen to have ended has uploaded before this look's list of artifacts is read.
    if [ $((w_look % 4)) = 0 ] && [ -z "$partner_end" ]; then read_partner "$w_partner"; fi
    w_look=$((w_look + 1))
    if api "repos/$GITHUB_REPOSITORY/actions/runs/$GITHUB_RUN_ID/artifacts?name=$w_name" "$d/list.json"; then
      found=$(jq -r --arg n "$w_name" --argjson run "$GITHUB_RUN_ID" '
        if (.total_count | type) != "number" then "wrong"
        elif .total_count == 0 then "none"
        elif .total_count > 1 or (.artifacts | length) != 1 then "many"
        else .artifacts[0]
          | if .name == $n and .expired == false and .workflow_run.id == $run and (.id | type) == "number"
              and ((.digest // "") | test("^sha256:[0-9a-f]{64}$"))
            then "ok \(.id) \(.digest)" else "wrong" end
        end' "$d/list.json" 2>/dev/null) || found=wrong
      case $found in
        none) [ -z "$partner_end" ] || w_after=$((w_after + 1)) ;;
        "ok "*)
          set -- $found
          art_id=$2 art_digest=$3
          return 0 ;;
        many) fail "$w_phase: the run holds more than one artifact named $w_name, and none is chosen" ;;
        *) fail "$w_phase: the artifact $w_name is not one of this run's that can be read" ;;
      esac
    fi
    case $partner_end in
      '') ;;
      success) [ "$w_after" -lt 2 ] || return 10 ;;
      *) return 11 ;;
    esac
    [ "$(date +%s)" -lt "$w_end" ] || return 12
    sleep "$look_seconds"
  done
}
download() { # PHASE WHAT FILE: the zip of the artifact that wait_for named, held to the digest the API gave for it
  api "repos/$GITHUB_REPOSITORY/actions/artifacts/$art_id/zip" "$3" || fail "$1: $2 could not be downloaded (last answer of the API: $last_http)"
  [ "sha256:$(sha256sum <"$3" | cut -d' ' -f1)" = "$art_digest" ] || fail "$1: the download of $2 does not have the digest the API names"
}
one_entry() { # PHASE ZIP NAME MOST OUT: the zip holds that one file and it is not over MOST bytes
  [ "$(unzip -Z1 "$2" 2>/dev/null)" = "$3" ] || fail "$1: the artifact holds something else than $3"
  unzip -p "$2" "$3" | head -c "$(($4 + 1))" >"$5"
  [ "$(stat -c %s "$5")" -le "$4" ] || fail "$1: $3 is too large"
}
# The tar of `docker save` names exactly the two images. The words are the caller's.
two_images() { # TAR WORDS
  tar -xOf "$1" manifest.json >"$d/manifest.json" 2>/dev/null || fail "$2"
  jq -e '(length == 2) and (([.[] | (.RepoTags // [])[]] | sort) == ["ctrlz/web-admin:lab", "ctrlz/web-panel:lab"])' "$d/manifest.json" >/dev/null 2>&1 || fail "$2"
}
size_in_bounds() {
  s_n=$(stat -c %s "$1") && [ "$s_n" -ge "$min_bytes" ] && [ "$s_n" -le "$max_bytes" ] || fail "seal: web.tar is not between $min_bytes and $max_bytes bytes"
}

# ---- key --------------------------------------------------------------------------------------------------------------
not_run() { # SCENARIO
  : >"$not_run_mark"
  # web-images was started by the word alone and cannot see this runner. Without this marker it would wait its whole bound
  # for a key and turn red a run that has only nothing to do.
  new_dir "$ws/vmlab-web-key" key
  : >"$ws/vmlab-web-key/not-run"
  note "### vmlab: $1 NOT RUN"
  note ""
  note "$1 NOT RUN: no dashboards were fetched and no row is proven."
  echo "::warning title=vmlab::$1 NOT RUN: no dashboards were fetched and no row is proven"
  output real=0
  output no_key=1
}
labweb_key() {
  rm -f "$not_run_mark"
  # For every scenario, and first: vmlab.yml names the token for web-images whether or not that job runs.
  words="key: no log of the runner's worker can be read, so it cannot be told whether the lab job was handed the install token"
  read_logs "$words"
  if any_holds "$token_name" "$words" $all_logs; then fail "key: the lab job was handed the install token ($token_name)"; fi
  [ -n "$job_logs" ] || fail "$words"
  real=$(sh "$here/.github/ci/vmlab.sh" real) || fail "key: vmlab.sh real failed"
  case $real in
    0) output real=0; return 0 ;;
    1) ;;
    *) fail "key: vmlab.sh real did not answer 0 or 1" ;;
  esac
  first_attempt key
  need=$(sh "$here/.github/ci/vmlab.sh" need) || fail "key: vmlab.sh need failed"
  scenario=${need%% *}
  need=${need#* }
  case $need in '' | *[!0-9]*) fail "key: vmlab.sh need did not answer a scenario and a number" ;; esac
  # The lab's own probe comes later and needs the tree; this is its rule (scripts/vmlab/vmlab.sh, have_kvm). web-images does
  # not wait for this answer before its HeroUI step (a wait there would put the run's token in front of the install token), so
  # its download is spent all the same: what the answer saves is the hand-over, and a red run that ran nothing.
  if ! { [ -c "$kvm" ] && { [ -w "$kvm" ] || sudo -n test -w "$kvm" 2>/dev/null; }; }; then not_run "$scenario"; return 0; fi
  if [ "$need" -gt 0 ]; then
    have=$(awk '$1 == "MemAvailable:" { print int($2 / 1024) }' "$meminfo" 2>/dev/null) || have=
    case $have in '' | *[!0-9]*) fail "key: MemAvailable of this runner cannot be read" ;; esac
    if [ "$have" -lt "$need" ]; then not_run "$scenario"; return 0; fi
  fi

  # In memory and not on the disk. The path is short: the agent's socket lives in it.
  k="$shm/vmlab-key-$GITHUB_RUN_ID"
  new_dir "$k" key
  g "$k" --pinentry-mode loopback --passphrase '' --quick-generate-key "vmlab run $GITHUB_RUN_ID" ed25519 cert 1d >/dev/null 2>&1 || fail "key: gpg made no key"
  fpr=$(g "$k" --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
  [ "${#fpr}" = 40 ] || fail "key: the new key has no fingerprint"
  g "$k" --pinentry-mode loopback --passphrase '' --quick-add-key "$fpr" cv25519 encr 1d >/dev/null 2>&1 || fail "key: gpg made no encryption key"
  pub="$ws/vmlab-web-key"
  new_dir "$pub" key
  g "$k" --armor --export "$fpr" >"$pub/key.asc" 2>/dev/null || fail "key: the public key could not be written"
  kill_agents "$k" || fail "key: the agent of gpg did not end"
  only_file "$pub" key.asc || fail "key: vmlab-web-key does not hold the one file key.asc"
  echo "key: $fpr"
  output real=1
}

# ---- seal -------------------------------------------------------------------------------------------------------------
labweb_seal() {
  [ -f "$opt/stack" ] || fail "seal: this job was not locked with lock-stack"
  [ -z "${HEROUI_AUTH_TOKEN+set}" ] || fail "seal: the install token reached this step"
  first_attempt seal
  # Made anew at once: a folder of the same name in the tree must not be what the upload step finds.
  sealed="$ws/vmlab-web-sealed"
  new_dir "$sealed" seal
  control="seal: the worker's log does not show the names of a job, so the lab job's check proves nothing"
  read_logs "$control"
  # $job_logs and not all: the name in another log says nothing about what the log of this job would show.
  any_holds "\"$token_name\"[[:space:]]*:" "$control" $job_logs || fail "$control"

  d=$(mktemp -d "$tmp/vmlab-seal.XXXXXX")
  h="$shm/vmlab-seal-$GITHUB_RUN_ID"
  new_dir "$h" seal
  trap 'gpgconf --homedir "$h" --kill all >/dev/null 2>&1 || true; rm -rf -- "$d" "$h"' EXIT

  # The folder of web.tar is the web user's, and a process of that user could put a link in its place at any time. So it is
  # judged, opened without following a link, and judged again on the copy alone.
  src="$opt/report/web.tar"
  [ -f "$src" ] && [ ! -L "$src" ] || fail "seal: there is no regular file web.tar from the image step"
  [ "$(stat -c %U "$src")" = "$web_user" ] || fail "seal: web.tar is not a file of $web_user"
  size_in_bounds "$src"
  dd if="$src" of="$d/web.tar" iflag=nofollow,nonblock bs=1M count=2049 2>/dev/null || fail "seal: web.tar could not be copied"
  size_in_bounds "$d/web.tar"
  two_images "$d/web.tar" "seal: web.tar does not hold exactly the two images (RepoTags)"

  st=0
  wait_for seal vmlab-web-key vmlab "$seal_minutes" || st=$?
  case $st in
    0) ;;
    10) echo "seal: the lab job ended without asking for images"; return 0 ;;
    11) fail "seal: the lab job ended ($partner_end) before it gave a key" ;;
    12) fail "seal: no key from the lab job in $seal_minutes minutes (the lab job is $partner_state; last answer of the API: $last_http)" ;;
    *) fail "seal: the wait for the key failed" ;;
  esac
  download seal "the key" "$d/key.zip"
  # The lab job's runner cannot hold the lab (not_run): this job ends green, with nothing sealed and so nothing uploaded.
  if [ "$(unzip -Z1 "$d/key.zip" 2>/dev/null)" = not-run ]; then
    note "web-images: the lab will not run on its runner, so no images are sealed"
    echo "seal: the lab job will not run on its runner, so no images are sealed"
    return 0
  fi
  one_entry seal "$d/key.zip" key.asc 8192 "$d/key.asc"
  # One primary key, one encryption subkey, and the name that this run's key step gave it. No private part.
  fprs=$(g "$h" --show-keys --with-colons "$d/key.asc" 2>/dev/null | awk -F: -v uid="vmlab run $GITHUB_RUN_ID" '
    $1 == "sec" || $1 == "ssb" { bad = 1 }
    $1 == "pub" { pubs++; next_is = "p" }
    $1 == "sub" { subs++; next_is = "s"; if (index($12, "e") == 0) bad = 1 }
    $1 == "uid" { uids++; if ($10 != uid) bad = 1 }
    $1 == "fpr" { if (next_is == "p") p = $10; if (next_is == "s") s = $10; next_is = "" }
    END { if (!bad && pubs == 1 && subs == 1 && uids == 1 && p != "" && s != "") print p, s }') || fprs=""
  [ -n "$fprs" ] || fail "seal: key.asc is not the public key of this run's lab job"
  fpr=${fprs% *}
  subkey=${fprs#* }

  printf 'FORMAT=1\nRUN_ID=%s\nSHA=%s\nKEY=%s\nTAR_SHA256=%s\nTAR_BYTES=%s\n' "$GITHUB_RUN_ID" "$GITHUB_SHA" "$fpr" \
    "$(sha256sum <"$d/web.tar" | cut -d' ' -f1)" "$(stat -c %s "$d/web.tar")" >"$d/about"
  # sh has no pipefail, so each part of the pipe writes its own status. They are read from the end of the pipe: a part that
  # fails makes the ones before it fail on the closed pipe.
  {
    rc=0; tar -cf - -C "$d" about web.tar || rc=$?; echo "$rc" >"$d/st.tar"
  } | {
    rc=0; zstd -q -T0 -3 || rc=$?; echo "$rc" >"$d/st.zstd"
  } | {
    rc=0; g "$h" --trust-model always --recipient-file "$d/key.asc" --cipher-algo AES256 --compress-algo none --encrypt -o "$sealed/web.tar.zst.gpg" 2>/dev/null || rc=$?; echo "$rc" >"$d/st.gpg"
  }
  for p in gpg zstd tar; do
    [ "$(cat "$d/st.$p" 2>/dev/null)" = 0 ] || fail "seal: $p failed, so the sealed file is not whole"
  done
  # --list-only: without it gpg asks for the private key, which this job does not hold, and ends with status 2.
  g "$h" --list-only --list-packets "$sealed/web.tar.zst.gpg" >"$d/packets" 2>/dev/null || fail "seal: the sealed file cannot be read back"
  keyid=$(printf '%s' "$subkey" | tail -c 16)
  [ "$(grep -c '^:pubkey enc packet:' "$d/packets")" = 1 ] && grep -q "^:pubkey enc packet:.* keyid $keyid\$" "$d/packets" ||
    fail "seal: the sealed file is not encrypted to the one key of the lab job"
  only_file "$sealed" web.tar.zst.gpg || fail "seal: vmlab-web-sealed does not hold the one file web.tar.zst.gpg"
  [ "$(stat -c %s "$sealed/web.tar.zst.gpg")" -le "$max_sealed" ] || fail "seal: the sealed file is over $max_sealed bytes"
  note "web-images: the two images are sealed to the lab job's key: $(stat -c %s "$sealed/web.tar.zst.gpg") bytes"
}

# ---- fetch ------------------------------------------------------------------------------------------------------------
drop_key() {
  dk=0
  if [ -d "$k" ]; then kill_agents "$k" || dk=1; rm -rf -- "$k" || dk=1; fi
  rm -rf -- "$ws/vmlab-web-key" || dk=1
  return "$dk"
}
about_holds() { # NAME VALUE
  [ "$(sed -n "s/^$1=//p" "$d/x/about")" = "$2" ] || fail "fetch: the sealed images are not of this run ($1)"
}
# One 64-byte slice of printable text for every 4 KB of a file. A window of few distinct bytes (a rule, an indent) is left
# out: a log would hold it by chance.
slices() {
  tr -c '\040-\176' '\n' <"$1" | awk '
    function telling(s,  i, c, n, seen) {
      split("", seen)
      for (i = 1; i <= length(s); i++) { c = substr(s, i, 1); if (!(c in seen)) { seen[c] = 1; n++ } }
      return n >= 16
    }
    {
      while (next_at < off + length($0) + 1) {
        i = next_at - off + 1
        if (i < 1) i = 1
        if (i + 63 > length($0)) break
        s = substr($0, i, 64)
        if (telling(s)) print s
        next_at += 4096
      }
      off += length($0) + 1
    }'
}
# The sweep of the logs searches for these (vmlab.sh): a log of a dashboard that quotes its code must not be published. Of the
# dependencies only HeroUI's files count; the runtime of Next and React is public, and an error of theirs in a log is evidence.
cut_slices() {
  : >"$needles"
  n=0
  for image in $images; do
    n=$((n + 1))
    cid=$(docker create --pull never "$image") || fail "fetch: a container of an image could not be made"
    docker cp "$cid:/app" "$d/app$n" >/dev/null 2>&1 || fail "fetch: the files of an image could not be copied out"
    docker rm "$cid" >/dev/null || fail "fetch: a container could not be removed"
  done
  find "$d"/app* -type f \( -name '*.js' -o -name '*.css' \) \( ! -path '*/node_modules/*' -o -path '*heroui*' \) >"$d/files"
  while IFS= read -r f; do slices "$f"; done <"$d/files" >"$d/needles"
  # The minifier folds the constant parts of the content security policy into one long literal, and the lab saves the response headers
  # of both dashboards. A slice out of that literal would find public text and empty the logs of a healthy run.
  sort -u "$d/needles" | grep -vF -e "'self'" -e "'none'" -e publickey-credentials- >"$needles" || true
  [ -s "$needles" ] || fail "fetch: no slice of the web build could be cut, so the logs could not be checked for its code"
}
labweb_fetch() {
  k="$shm/vmlab-key-$GITHUB_RUN_ID"
  [ -d "$k" ] || fail "fetch: there is no key of this run (the key step did not make one)"
  d=$(mktemp -d "$tmp/vmlab-fetch.XXXXXX")
  trap 'drop_key || true; rm -rf -- "$d"' EXIT
  first_attempt fetch
  started=$(date +%s)
  st=0
  wait_for fetch vmlab-web-sealed web-images "$fetch_minutes" || st=$?
  case $st in
    0) ;;
    10) fail "fetch: the image job gave no images" ;;
    11) fail "fetch: the image job ended $partner_end; its log has the reason" ;;
    12) fail "fetch: no images in $fetch_minutes minutes (the image job is $partner_state; last answer of the API: $last_http)" ;;
    *) fail "fetch: the wait for the images failed" ;;
  esac
  waited=$((($(date +%s) - started) / 60))
  download fetch "the sealed images" "$d/sealed.zip"
  one_entry fetch "$d/sealed.zip" web.tar.zst.gpg "$max_sealed" "$d/sealed.gpg"
  rm -f "$d/sealed.zip"
  sealed_bytes=$(stat -c %s "$d/sealed.gpg")
  fpr=$(g "$k" --with-colons --list-keys 2>/dev/null | awk -F: '$1 == "fpr" { print $10; exit }')
  # Decrypted to a file, and unpacked only when gpg says the whole of it was read and unchanged.
  rc=0
  g "$k" --status-fd 3 -o "$d/sealed.tar.zst" --decrypt "$d/sealed.gpg" 3>"$d/status" 2>/dev/null || rc=$?
  [ "$rc" = 0 ] && grep -qx '\[GNUPG:\] DECRYPTION_OKAY' "$d/status" || fail "fetch: the sealed images could not be decrypted whole"
  drop_key || fail "fetch: the key could not be destroyed"
  rm -f "$d/sealed.gpg"
  zstd -q -d "$d/sealed.tar.zst" -o "$d/sealed.tar" || fail "fetch: the sealed images could not be unpacked"
  rm -f "$d/sealed.tar.zst"

  [ "$(tar -tf "$d/sealed.tar")" = "$(printf 'about\nweb.tar')" ] || fail "fetch: the sealed images are not of this run (entries)"
  mkdir "$d/x"
  tar -xf "$d/sealed.tar" -C "$d/x" about web.tar || fail "fetch: the sealed images could not be unpacked"
  rm -f "$d/sealed.tar"
  [ -f "$d/x/about" ] && [ ! -L "$d/x/about" ] && [ -f "$d/x/web.tar" ] && [ ! -L "$d/x/web.tar" ] || fail "fetch: the sealed images are not of this run (entries)"
  about_holds FORMAT 1
  about_holds RUN_ID "$GITHUB_RUN_ID"
  about_holds SHA "$GITHUB_SHA"
  about_holds KEY "$fpr"
  tar_bytes=$(stat -c %s "$d/x/web.tar")
  about_holds TAR_BYTES "$tar_bytes"
  about_holds TAR_SHA256 "$(sha256sum <"$d/x/web.tar" | cut -d' ' -f1)"
  two_images "$d/x/web.tar" "fetch: the sealed images are not of this run (RepoTags)"

  docker load -i "$d/x/web.tar" >/dev/null 2>&1 || fail "fetch: docker load failed"
  for image in $images; do
    [ "$(docker image inspect -f '{{.Os}}/{{.Architecture}}' "$image" 2>/dev/null)" = linux/amd64 ] || fail "fetch: a loaded image is not linux/amd64 (Architecture)"
    [ "$(docker image inspect -f '{{.Config.User}}' "$image" 2>/dev/null)" = 65532:65532 ] || fail "fetch: a loaded image does not run as 65532:65532 (User)"
    label=$(docker image inspect -f '{{index .Config.Labels "org.ctrlz.lab"}}' "$image" 2>/dev/null) || fail "fetch: a loaded image cannot be read (label)"
    # "<no value>" is how some Docker versions print a label that is not there.
    case $label in '' | '<no value>') ;; *) fail "fetch: a loaded image is a stand-in of the lab, not a dashboard (label)" ;; esac
  done
  cut_slices
  rm -rf -- "$d"
  note "vmlab: the two real dashboards came from the job web-images after $waited minute(s): $sealed_bytes bytes sealed, $tar_bytes bytes of images"
  echo "fetch: the two images are loaded"
}

phase=${1:-}
case $phase in
  key | seal | fetch)
    case ${GITHUB_RUN_ID:-} in '' | *[!0-9]*) fail "$phase: GITHUB_RUN_ID is not a number" ;; esac
    "labweb_$phase" ;;
  *) fail "usage: labweb.sh key|seal|fetch" ;;
esac

# The transport of the off-site pull (p7-admin-ops 9.5). It runs on the second machine, started by the Go side as
# `sh -c "$script" pull.sh VERB HOST KEY KNOWN ARGS...`, and holds the only rsync and ssh command lines the pull has. Every argument was
# judged by the Go side (names and paths of a fixed alphabet); nothing here is built from what the server sent.
#
#   catalog DEST                the catalog files, top level only
#   objects DEST MAXSIZE        the objects named on standard input (slash paths), never over a file there, no links, no devices
#   ack N HASH                  `ack N HASH` as a command of its own: the forced command of the account writes it to one file
#
# Nothing is ever deleted at either end: there is no --delete, and the account is read only (rrsync -ro).
set -eu
verb=${1:?}; host=${2:?}; key=${3:?}; known=${4:?}
shift 4
ssh_cmd="ssh -i $key -o BatchMode=yes -o IdentitiesOnly=yes -o UserKnownHostsFile=$known -o StrictHostKeyChecking=yes -o ConnectTimeout=20 -o ServerAliveInterval=15 -o ServerAliveCountMax=4"
remote="ctrlz-pull@$host"
common="--no-times --no-perms --no-owner --no-group --no-links --no-devices --no-specials --timeout=300"
case "$verb" in
  catalog)
    dest=${1:?}
    # shellcheck disable=SC2086
    exec rsync -d $common --max-size=256M --include='catalog-*.jsonl' --exclude='*' -e "$ssh_cmd" "$remote:./" "$dest/"
    ;;
  objects)
    dest=${1:?}; max=${2:?}
    # shellcheck disable=SC2086
    exec rsync --files-from=- --ignore-existing $common --max-size="$max" -e "$ssh_cmd" "$remote:./" "$dest/"
    ;;
  ack)
    n=${1:?}; hash=${2:?}
    # shellcheck disable=SC2086
    exec $ssh_cmd "$remote" "ack $n $hash"
    ;;
  *)
    echo "pull.sh: unknown verb" >&2
    exit 2
    ;;
esac

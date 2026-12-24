#!/bin/sh
# Write deploy/compose/.env from the detected RAM (R37). The rule is the one of internal/hostcheck/profile.go, which
# `ctrlz install` follows, and internal/lint TestSelectProfileFollowsTheRuleOfTheInstall runs both over the same sizes:
#   from 5.5 GiB of MemTotal  mini
#   from 7.5 GiB              small
#   from 12 GiB               standard
# and below 5.5 GiB nothing. A profile given on the command line may be smaller than the memory allows, never larger.
# With --force and no profile given, an .env that names one keeps it: an existing server keeps the profile it has.
# An existing .env is kept unless --force is given. CTRLZ_MEMINFO names another /proc/meminfo, for that test.
set -eu
here=$(cd "$(dirname "$0")/.." && pwd)
dir="$here/deploy/compose"
meminfo=${CTRLZ_MEMINFO:-/proc/meminfo}
profile=""
force=0
for a in "$@"; do
  case "$a" in
    --force) force=1 ;;
    mini|small|standard) profile="$a" ;;
    *) echo "usage: select-profile.sh [mini|small|standard] [--force]" >&2; exit 2 ;;
  esac
done
if [ -e "$dir/.env" ] && [ "$force" -ne 1 ]; then
  echo ".env exists; use --force to replace it" >&2
  exit 1
fi
kept=""
if [ -e "$dir/.env" ]; then
  kept=$(awk -F= '$1 == "CTRLZ_PROFILE" { v = $2; sub(/\r$/, "", v) } END { print v }' "$dir/.env")
  case "$kept" in mini|small|standard) ;; *) kept="" ;; esac
fi
[ -n "$profile" ] || profile="$kept"
rank() { case "$1" in mini) echo 1 ;; small) echo 2 ;; standard) echo 3 ;; *) echo 0 ;; esac; }
# The kept profile is not judged against the memory: the server runs it already.
if [ -z "$profile" ] || [ "$profile" != "$kept" ]; then
  kb=$(awk '/^MemTotal:/ {print $2}' "$meminfo" 2>/dev/null || true)
  kb=${kb:-0}
  if [ "$kb" -eq 0 ]; then
    # A system with no /proc/meminfo: the profile cannot be chosen, and a given one is taken as it is.
    [ -n "$profile" ] || { echo "cannot read /proc/meminfo; pass mini, small or standard" >&2; exit 1; }
  else
    # 5.5 GiB, 7.5 GiB and 12 GiB in kB.
    if [ "$kb" -ge 12582912 ]; then allowed=standard
    elif [ "$kb" -ge 7864320 ]; then allowed=small
    elif [ "$kb" -ge 5767168 ]; then allowed=mini
    else
      echo "this host has $((kb / 1024)) MiB of memory; the panel needs at least 5632 MiB (5.5 GiB), which a server sold as 6 GB has" >&2
      exit 1
    fi
    [ -n "$profile" ] || profile="$allowed"
    if [ "$(rank "$profile")" -gt "$(rank "$allowed")" ]; then
      echo "this host has $((kb / 1024)) MiB of memory, which allows the profile $allowed at most, not $profile" >&2
      exit 1
    fi
  fi
fi
# --force replaces the whole file from .env.example and a profile, so the host names, ports and secret directory
# of an install that is upgrading would be lost with no way back (round 17 fix gate, admin-r17-25). The old file
# is kept first, under the first free name .env.bak, .env.bak.2, ...; a backup is never overwritten.
if [ -e "$dir/.env" ]; then
  bak="$dir/.env.bak"
  n=1
  while [ -e "$bak" ]; do n=$((n + 1)); bak="$dir/.env.bak.$n"; done
  cp -p "$dir/.env" "$bak"
  echo "the old .env is kept as $bak; copy your host names, ports and secret directory back from it" >&2
fi
{
  cat "$dir/.env.example"
  echo
  echo "# --- profile: $profile (profiles/$profile.env) ---"
  cat "$dir/profiles/$profile.env"
} > "$dir/.env"
echo "profile: $profile -> $dir/.env"

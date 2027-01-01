#!/usr/bin/env bash
# The scenario `standard` of p6-ops 11.6.1 (T-373, D220): the panel alone, installed with --profile standard from the same signed
# offline bundle as `base`, then doctor, a repeated install, a reboot, the memory limits Docker holds and the users of the bind
# mounts, and no OOM kill in the kernel log. No node and no client: the machine needs what the runner can give, and a runner
# that cannot give it ends the run with NOT RUN (infra.sh). Sourced by vmlab.sh after steps.sh, which holds the shared steps.
# Only internal/vmlab/standard_judge_test.go decides a verdict; every function here records what it read.
# shellcheck disable=SC2155

SC_NODES=""
SC_FREE=0
SC_PROFILE=standard
# The edge of the profile `standard` is 12 GiB of MemTotal (internal/hostcheck). The kernel keeps a few hundred MiB of what qemu
# gives it, so 12800 MiB is the least that passes it, and 13184 MiB is what a runner with 14,200 MiB to give leaves after its own
# 1 GiB.
SC_PANEL_MIN_MIB=12800
SC_PANEL_MAX_MIB=13184
SC_SKIP_SMALL=1

# What the kernel says when it kills for memory, a cgroup's own limit included.
KERNEL_OOM='Out of memory|Memory cgroup out of memory|oom-kill:|oom_reaper:|invoked oom-killer'

# sfact CASE NAME VALUE: one reading of the scenario, judged by name.
sfact() { mkdir -p "$OUT/standard"; printf '%s\t%s\t%s\n' "$1" "$2" "${3:--}" | out_append standard/facts.tsv; }

# standard_secrets [DIR]: the values in the panel's own secret files go on the list the judge searches every log for, and none is
# printed. This scenario signs nobody in, so without them the list is empty and a search of the logs proves nothing. Of a PEM
# file the body of a private key is taken; of a text file each word of 32 characters or more, as every secret the product
# makes is. A raw key is left out: no log line can hold its bytes.
standard_secrets() {
  local v n=0
  while IFS= read -r v; do
    n=$((n + 1))
    secret_add "$v"
  done < <(vms panel "${1:-/srv/ctrlz/secrets}" <<'EOF'
for f in "$1"/*; do
  case ${f##*/} in *_pub | pub_*) continue ;; esac
  [ -f "$f" ] || continue
  if grep -q -e '-----BEGIN' "$f"; then
    awk '/^-----BEGIN .*PRIVATE KEY-----/ { k = 1; next } /^-----END / { k = 0 } k && length($0) >= 16' "$f"
  elif [ "$(LC_ALL=C tr -d '[:print:][:space:]' <"$f" | wc -c)" -eq 0 ]; then
    tr -s ' \t\r' '\n' <"$f" | awk 'length($0) >= 32'
  fi
done
EOF
  )
  [ "$n" -gt 0 ] || { fail "no secret of the panel was read, so no log can be searched for one"; return 1; }
  log "$n secret values of the panel are on the list of the judge"
}

# The first step after the shared install, so it is also where the secrets that the install made go on the judge's list.
step_standard_healthy() {
  local h rc=0
  standard_secrets || rc=1
  h=$(panel_healthy_soon)
  sfact install healthy "$h"
  [ "$h" = 1 ] && [ "$rc" = 0 ]
}

# step_standard_limits: what Docker holds for every container of the stack (its memory limit, its state, the user its main process
# runs as, whether the kernel killed it) and each bind mount with the owner and mode of what it points at.
step_standard_limits() {
  mkdir -p "$OUT/standard"
  vms panel <<'EOF' | out_put standard/containers.tsv
for c in $(docker ps -aq --filter label=com.docker.compose.project=ctrlz); do
  # Names, numbers and words with no space in them, so read splits them as they are.
  read -r svc oneoff mem status pid oomk <<<"$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}} {{index .Config.Labels "com.docker.compose.oneoff"}} {{.HostConfig.Memory}} {{.State.Status}} {{.State.Pid}} {{.State.OOMKilled}}' "$c")"
  uid=-
  # The kernel's word about the running process, not the image's or compose's word about what it should be.
  [ "$status" != running ] || uid=$(awk '$1 == "Uid:" { print $2 }' "/proc/$pid/status" 2>/dev/null)
  printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$svc" "$oneoff" "$mem" "$status" "${uid:-unread}" "$oomk"
done
EOF
  vms panel <<'EOF' | out_put standard/mounts.tsv
for c in $(docker ps -aq --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.oneoff=False); do
  svc=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.service"}}' "$c")
  # The paths of the release and of /srv and /etc hold no space.
  docker inspect -f '{{range .Mounts}}{{if eq .Type "bind"}}{{.Destination}} {{.Source}} {{.RW}}{{println}}{{end}}{{end}}' "$c" |
    while read -r dst src rw; do
      [ -n "$dst" ] || continue
      printf '%s\t%s\t%s\t%s\t%s\n' "$svc" "$dst" "$src" "$rw" "$(stat -L -c $'%u\t%g\t%a\t%F' "$src" 2>/dev/null || echo unread)"
    done
done
EOF
  sfact host memtotal-kib "$(vms panel <<'EOF'
awk '$1 == "MemTotal:" { print $2 }' /proc/meminfo
EOF
)"
  # The one line of compose.env the profile is named by.
  sfact host profile "$(vms panel <<'EOF'
sed -n 's/^CTRLZ_PROFILE=//p' /etc/ctrlz/compose.env | tail -n 1
EOF
)"
}

# step_standard_repeat: the install of the same release again over the running panel: it ends 0, makes no container again and
# restarts none, and finds the first admin.
step_standard_repeat() {
  mkdir -p "$OUT/install"
  : >"$OUT/install/ways.tsv"
  way_ids >"$WORK/ids.before" || true
  way_install repeat
  way_after repeat
}

# standard_kernel_read PHASE: what the kernel said since this boot: how many lines, and how many of them are the OOM killer's. The
# count of lines is there so that a log that was not read never reads as one with no kill.
standard_kernel_read() {
  local row
  mkdir -p "$OUT/standard"
  row=$(vms panel "$KERNEL_OOM" "$RD" <<'EOF'
journalctl -k -b --no-pager -o cat >"$2/klog"
printf '%s\t%s' "$(grep -c . "$2/klog" || true)" "$(grep -cE "$1" "$2/klog" || true)"
EOF
  ) || row=$'unread\tunread'
  printf '%s\t%s\n' "$1" "$row" | out_append standard/oom.tsv
}

# The log of the boot that installed the panel is read before the reboot ends it.
step_standard_reboot() {
  mkdir -p "$OUT/standard"
  : >"$OUT/standard/oom.tsv"
  standard_kernel_read before-reboot
  : >"$OUT/reboot.tsv"
  reboot_machine panel
}

step_standard_doctor() {
  local rc=0
  mkdir -p "$OUT/standard"
  vms panel <<'EOF' >"$WORK/doctor.out" 2>&1 || rc=$?
/usr/local/sbin/ctrlz doctor
EOF
  echo "$rc" | out_put standard/doctor-reboot.rc
  cp "$WORK/doctor.out" "$OUT/standard/doctor-reboot.txt"
}

# step_standard_oom: the kernel log of the boot after the reboot, then the positive control: a container with 32 MiB that fills its
# memory. The same search must find that kill, or the two clean readings before it prove nothing.
step_standard_oom() {
  local rc
  standard_kernel_read after-reboot
  rc=$(vms panel <<'EOF'
img=$(docker inspect -f '{{.Image}}' "$(docker ps -q --filter label=com.docker.compose.project=ctrlz --filter label=com.docker.compose.service=caddy --filter label=com.docker.compose.oneoff=False | head -n 1)")
rc=0
docker run --rm --name vmlab-oom --pull never --network none --memory 32m --memory-swap 32m --entrypoint sh "$img" -c 'a=x; while :; do a="$a$a"; done' >/dev/null 2>&1 || rc=$?
echo "$rc"
EOF
  ) || rc=unread
  sfact oom control-rc "$rc"
  sleep 5
  standard_kernel_read control
}

scenario_standard() {
  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step install-panel crit step_install_panel
  run_step healthy soft step_standard_healthy
  run_step doctor soft step_doctor
  run_step limits soft step_standard_limits
  run_step repeat soft step_standard_repeat
  run_step reboot soft step_standard_reboot
  run_step doctor-reboot soft step_standard_doctor
  run_step oom soft step_standard_oom
  run_step canary-end soft step_canary_end
}

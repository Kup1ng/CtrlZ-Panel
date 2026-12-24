#!/usr/bin/env bash
# The machines and the network of the lab: host tools, the bridge with its logging drop, the cloud-init seeds, QEMU, and the
# collection of the log directory. Sourced by vmlab.sh after lib.sh.

# ---- the host ----------------------------------------------------------------------------------------------------------
# The packages are the ones of Ubuntu 24.04's archive on the runner; on the owner's servers they are installed already. This
# is the one place the script fetches packages, and only on the host that runs the lab, never in a machine of it (those have
# no route out). The orchestrator announces it with the image fetch (fixed rule 4).
prepare_host() {
  local t
  local need=()
  for t in qemu-system-x86_64 qemu-img cloud-localds nft jq xxd openssl base32 curl ssh scp; do
    command -v "$t" >/dev/null 2>&1 || need+=("$t")
  done
  if [ "${#need[@]}" -gt 0 ]; then
    log "installing the host tools: ${need[*]}"
    $SUDO apt-get update -qq
    $SUDO apt-get install -y -qq --no-install-recommends qemu-system-x86 qemu-utils cloud-image-utils nftables jq xxd openssl coreutils curl openssh-client >&2
  fi
  for t in qemu-system-x86_64 qemu-img cloud-localds nft jq xxd openssl base32 curl ssh scp; do
    command -v "$t" >/dev/null 2>&1 || die "the host tool $t is missing"
  done
  $SUDO modprobe nf_log_syslog 2>/dev/null || true
  $SUDO modprobe vhost_net 2>/dev/null || true
}

# ---- the host's settings ------------------------------------------------------------------------------------------------
# The host settings the lab turns off, and where their values of before are kept: one file each in $WORK, not in $WORK/state. A run
# that was killed restored nothing, and the next run's reset would otherwise record the 0 as the value to go back to. On a server
# that stays, forwarding left off and bridged packets past iptables break what Docker runs beside the lab, with no message.
LAB_SYSCTLS="net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.bridge.bridge-nf-call-iptables net.bridge.bridge-nf-call-ip6tables"
host_sysctls_off() {
  local k f
  for k in $LAB_SYSCTLS; do
    f=${VMLAB_PROC_SYS:-/proc/sys}/${k//.//}
    [ -r "$f" ] || continue # the bridge ones exist only where br_netfilter is loaded
    [ -s "$WORK/sysctl.$k" ] || cat "$f" >"$WORK/sysctl.$k" # never over an older one: that one is the host's own value
    $SUDO sysctl -qw "$k=0"
  done
}
host_sysctls_restore() {
  local k v
  for k in $LAB_SYSCTLS; do
    [ -s "$WORK/sysctl.$k" ] || continue
    v=$(cat "$WORK/sysctl.$k")
    if $SUDO sysctl -qw "$k=$v" 2>/dev/null; then
      rm -f "$WORK/sysctl.$k"
    else
      log "$k is not back at $v; $WORK/sysctl.$k keeps the value for the next run"
    fi
  done
}

# ---- the network --------------------------------------------------------------------------------------------------------
# One bridge. The host has the gateway address on it and forwards nothing. A packet of a machine that is not for the lab
# (any address outside 10.77.0.0/24 and fd77:7a62:1::/64, link-local and multicast aside) reaches the host's prerouting hook,
# where it is logged with the mark VMLAB-OUT and dropped. That log is the whole of 11.5.
net_up() {
  local r
  $SUDO ip link add "$BRIDGE" type bridge
  $SUDO ip addr add "$GW4/24" dev "$BRIDGE"
  $SUDO ip -6 addr add "$GW6/64" dev "$BRIDGE" nodad
  $SUDO ip link set "$BRIDGE" up
  for r in $ROLES; do
    $SUDO ip tuntap add dev "vmlab-$r" mode tap user "$(id -un)"
    $SUDO ip link set "vmlab-$r" master "$BRIDGE"
    $SUDO ip link set "vmlab-$r" up
  done
  # The host forwards nothing for the lab. And a host that runs Docker (the GitHub runner does) passes bridged packets through
  # iptables, whose FORWARD policy is DROP: the machines of the lab could then not reach each other. The lab's own table below
  # judges what leaves it.
  host_sysctls_off
  $SUDO nft -f - <<EOF
table inet vmlab {
  chain pre {
    type filter hook prerouting priority raw; policy accept;
    iifname "$BRIDGE" ip daddr { $LAB4_NET, $L13_NET } accept
    iifname "$BRIDGE" ip daddr { 224.0.0.0/4, 255.255.255.255, 0.0.0.0 } accept
    iifname "$BRIDGE" ip6 daddr { $LAB6_NET, fe80::/10, ff00::/8 } accept
    iifname "$BRIDGE" meta nfproto { ipv4, ipv6 } log prefix "VMLAB-OUT " counter drop
  }
}
EOF
  log "network up: $BRIDGE, outside link logs and drops"
}

net_down() {
  local r
  $SUDO nft delete table inet vmlab 2>/dev/null || true
  for r in $ROLES; do $SUDO ip link del "vmlab-$r" 2>/dev/null || true; done
  $SUDO ip link del "$BRIDGE" 2>/dev/null || true
  host_sysctls_restore
}

# The kernel log of the host holds the drop lines. It is followed from now on into one file, with the Unix time of each line,
# because the judge cuts the log by the times of the steps.
capture_start() {
  mkdir -p "$OUT/outside"
  : >"$OUT/outside/drop.log"
  ( $SUDO journalctl -k -f -o short-unix --no-pager --since now 2>/dev/null | grep --line-buffered VMLAB-OUT >>"$OUT/outside/drop.log" ) &
  state_set capture_pid "$!"
  sleep 2
}
capture_stop() {
  sleep 3 # the last lines are still in the pipe
  $SUDO pkill -f 'journalctl -k -f -o short-unix' 2>/dev/null || true
  wait 2>/dev/null || true
}

# ---- the machines ---------------------------------------------------------------------------------------------------------
make_ssh_key() {
  [ -f "$WORK/id_lab" ] || ssh-keygen -q -t ed25519 -N '' -C vmlab -f "$WORK/id_lab"
}

# node_addrs ROLE: the addresses a role sends from. A node also owns its DNS_IP and PROXY_IP, which an upstream query may bind.
role_addrs4() {
  case $1 in
    node1|node2) echo "${IP4[$1]},${DNS_IP[$1]},${PROXY_IP[$1]}" ;;
    *) echo "${IP4[$1]}" ;;
  esac
}

make_seed() { # ROLE
  local r=$1 d="$WORK/seed-$1" extra=""
  mkdir -p "$d"
  case $r in node1|node2) extra="      - ${DNS_IP[$r]}/24
      - ${PROXY_IP[$r]}/24" ;; esac
  printf 'instance-id: vmlab-%s-%s\nlocal-hostname: lab-%s\n' "$r" "$(state_get run_id)" "$r" >"$d/meta-data"
  cat >"$d/user-data" <<EOF
#cloud-config
hostname: lab-$r
manage_etc_hosts: true
ssh_pwauth: false
package_update: false
package_upgrade: false
users:
  - name: ubuntu
    shell: /bin/bash
    lock_passwd: true
    sudo: ALL=(ALL) NOPASSWD:ALL
    ssh_authorized_keys:
      - $(cat "$WORK/id_lab.pub")
runcmd:
  # The base image's own timers download from the internet. They are not the product, they would fill the log of the outside
  # link before the test starts, and the product's own host steps (server.sh, node.sh) mask the same set on a node.
  - [ systemctl, mask, --now, apt-daily.timer, apt-daily-upgrade.timer, apt-daily.service, apt-daily-upgrade.service, motd-news.timer, motd-news.service, fwupd-refresh.timer, update-notifier-download.timer, update-notifier-motd.timer, esm-cache.service, apt-news.service, ua-timer.timer, snapd.service, snapd.socket, snapd.seeded.service, unattended-upgrades.service ]
EOF
  cat >"$d/network-config" <<EOF
version: 2
ethernets:
  nic0:
    match:
      macaddress: "${MAC[$r]}"
    set-name: eth0
    dhcp4: false
    dhcp6: false
    accept-ra: false
    addresses:
      - ${IP4[$r]}/24
      - ${IP6[$r]}/64
$extra
    routes:
      - to: default
        via: $GW4
      - to: "::/0"
        via: $GW6
    nameservers:
      addresses: [$GW4]
EOF
  cloud-localds -N "$d/network-config" "$WORK/$r-seed.iso" "$d/user-data" "$d/meta-data"
}

vm_disk() { # ROLE: a fresh overlay on the verified base image
  qemu-img create -q -f qcow2 -F qcow2 -b "$WORK/base.img" "$WORK/$1.qcow2" "${DISK[$1]}"
}

vm_start() { # ROLE
  local r=$1
  $SUDO qemu-system-x86_64 -name "lab-$r" -machine q35,accel=kvm -cpu host -smp "${CPUS[$r]}" -m "${MEM[$r]}" -display none \
    -serial "file:$OUT/console-$r.log" \
    -drive "file=$WORK/$r.qcow2,if=virtio,format=qcow2" -drive "file=$WORK/$r-seed.iso,if=virtio,format=raw,readonly=on" \
    -netdev "tap,id=n0,ifname=vmlab-$r,script=no,downscript=no" -device "virtio-net-pci,netdev=n0,mac=${MAC[$r]}" \
    -object rng-random,id=rng0,filename=/dev/urandom -device virtio-rng-pci,rng=rng0 \
    -pidfile "$WORK/$r.pid" -daemonize
}

# vm_kill is a power cut: no shutdown, no flush. 11.6 says power-off, and a cut is what the product must survive.
vm_kill() {
  local pid; pid=$($SUDO cat "$WORK/$1.pid" 2>/dev/null || true)
  [ -n "$pid" ] && $SUDO kill -9 "$pid" 2>/dev/null || true
  sleep 2
}

vms_start_all() {
  local r
  state_set run_id "$(now)"
  for r in $ROLES; do vm_disk "$r"; make_seed "$r"; vm_start "$r"; done
}

vms_stop_all() {
  local r
  for r in $ROLES; do vm_kill "$r"; done
}

# ---- the log directory -----------------------------------------------------------------------------------------------
# meta.env: the facts the judge reads from the lab configuration. The addresses are the ones the network above gives, so the
# roles of the outside log are known without asking a machine.
write_meta() {
  local r
  {
    echo "FORMAT=1"
    echo "RUNNER_KVM=1"
    echo "RELEASE=$(cat "$REL/VERSION" 2>/dev/null || echo unknown)"
    echo "SOAK_MINUTES=$SOAK_MINUTES"
    echo "FAILOVER_MAX_SECONDS=90"
    echo "ZONE=$ZONE"
    echo "EXPECT_ANSWER=${DNS_IP[node1]}"
    for r in $ROLES; do echo "ADDR_$r=$(role_addrs4 "$r"),${IP6[$r]}"; done
    echo "DNS_IP_node1=${DNS_IP[node1]}"
    echo "DNS_IP_node2=${DNS_IP[node2]}"
    echo "GATEWAY=$GW4,$GW6"
  } | out_put meta.env
}

# The allowances of 11.5 that the lab configuration adds to the root hints: the configured upstreams of a node. The lab gives
# its nodes none (resolve_mode recursive), so the file holds only its header; a lab that configured one writes its row here
# from the same variable that configured it.
write_allow() {
  printf '# role\tproto\tport\taddress: a destination the lab configuration gave a node on purpose\n' | out_put outside/allow.tsv
}

collect_finish() {
  capture_stop
  write_allow
  # The root hints of the node's package are the one table of 11.5 that is data of the machine and not of the lab.
  vm node1 'cat /usr/share/dns/root.hints 2>/dev/null || cat /var/lib/unbound/root.hints 2>/dev/null || true' 2>/dev/null | out_put outside/root.hints || true
  [ -s "$OUT/outside/root.hints" ] || : >"$OUT/outside/root.hints"
  $SUDO chmod -R a+rX "$OUT" 2>/dev/null || true
}

lab_cleanup() {
  set +e
  capture_stop
  vms_stop_all
  net_down
}

# reset_run_state: a run starts from nothing. The work and log directories persist on the owner's server (O18), and what an
# earlier run left there is not this run's: the admin's password and TOTP seed (admin_session would log in with them against a
# new panel), the node ids, the appended result files, and a probe flag of a power case. Only files the script itself writes
# are removed, by name, so a directory given by mistake loses nothing else (P6O15-r1-8).
reset_run_state() {
  local d
  rm -rf "$WORK/state" "$WORK/jar" "$WORK/tjar" "$WORK/keys-pub" "$WORK/probe-stop" "$WORK/probe.stop" "$WORK/probe-failover" "$WORK/api.body" "$WORK/api.code"
  mkdir -p "$WORK/state"
  for d in steps outside check install listeners power soak upgrade l13; do rm -rf "${OUT:?}/$d"; done
  rm -f "$OUT"/*.tsv "$OUT"/*.txt "$OUT"/*.rc "$OUT"/*.env "$OUT"/console-*.log
  mkdir -p "$OUT/steps" "$OUT/outside" "$OUT/check" "$OUT/install" "$OUT/listeners" "$OUT/power" "$OUT/soak"
}

# ---- the whole run ---------------------------------------------------------------------------------------------------------
lab_main() {
  reset_run_state
  : >"$OUT/steps.tsv"
  : >"$WORK/secrets.list"
  chmod 600 "$WORK/secrets.list"
  trap lab_cleanup EXIT
  prepare_host
  write_meta
  make_ssh_key
  net_up
  capture_start
  vms_start_all

  run_step boot crit step_boot
  run_step canary-start soft step_canary_start
  run_step check-fake-os soft step_check_fake_os
  run_step install-panel crit step_install_panel
  run_step install-nodes crit step_install_nodes
  run_step install-repeat soft step_install_repeat
  run_step ipv6-fetch soft step_ipv6_fetch
  run_step l13 soft step_l13
  run_step protocols soft step_protocols
  run_step listeners soft step_listeners
  run_step host-filter soft step_host_filter
  run_step linux-dot soft step_linux_dot
  run_step import-kinds soft step_import_kinds
  run_step root-rotation soft step_root_rotation
  run_step upgrade-unbound soft step_upgrade_unbound
  run_step power-off-panel soft step_power_off_panel
  run_step power-off-primary soft step_power_off_primary
  run_step reboot soft step_reboot
  run_step doctor soft step_doctor
  run_step panel-upgrade soft step_panel_upgrade
  run_step cert-renew soft step_cert_renew
  run_step soak soft step_soak
  run_step admin-term soft step_admin_term
  run_step canary-end soft step_canary_end

  collect_finish
  # The verdict is the judge's. The script's own exit says only whether the lab ran to its end.
  if [ "$ABORT" = 1 ]; then die "an install step failed, so the later steps were skipped (see steps.tsv)"; fi
  say "the lab ran to its end; judge it with CTRLZ_VMLAB=1 CTRLZ_VMLAB_LOGS=$OUT CTRLZ_VMLAB_SECRETS=$WORK/secrets.list go test ./internal/vmlab -run TestVMLab"
}

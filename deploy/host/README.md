# deploy/host: scripts that run on the panel server itself

This directory holds what runs on the host, outside the Compose stack. Today that is one script.

## ctrlz-acme-renew

The public Let's Encrypt certificate of the three web hosts of the panel stack: the panel host, the admin host and the claim
page host (`CTRLZ_PANEL_HOST`, `CTRLZ_ADMIN_HOST` and `CLAIM_HOST` of the settings file of the host's layout, see below). One
certificate names all three.

It is a **stopgap**. It stays until ACME runs inside the panel (P6, T-346); then this script, its units and its timer are
removed. It lives here only so that what runs on the server can be read, reviewed and rebuilt (Plan.md D81 tells its history,
D82 added the claim host).

### Why a host script

HTTP-01 needs port 80, which only Caddy holds, and the firewall gives Caddy no egress on purpose. So an issuance stops Caddy
for the length of one lego run (about 30 seconds on the test server), runs lego in a container with the host network, writes
the new pair into Caddy's TLS directory and starts Caddy again. Every path that stops Caddy starts it again: the EXIT trap, the
the stop step of the unit (`--recover`), and after a reboot `ctrlz-acme-recover.service` (a marker file,
`/var/lib/ctrlz-acme/caddy-stopped`, says "this script stopped Caddy").
A reinstall of lego's copy (a restart of Caddy, no issuance) sets the marker too, and a failed install or activation after an issuance counts as a failed attempt, so the next attempts back off.

### Two layouts, and no flag to remember

The panel server was installed by hand from the old tree, and `ctrlz adopt` converts it to the release layout (spec
p7-panel-convert). The same script serves before, after and on the way back: each run looks at the disk and decides.

| | Old layout | Release layout |
|---|---|---|
| Taken when | there is no `/opt/ctrlz/current` and no `/etc/ctrlz/compose.env`, the old Compose file and `.env` are there, and `adopt.json` does not say `adopted` | `/opt/ctrlz/current` is a link to a tree with `deploy/compose/release.yml`, and `/etc/ctrlz/compose.env` is there |
| Host names | `/opt/ctrlz/deploy/compose/.env` | `/etc/ctrlz/compose.env` |
| `domain-apply` lock | `/opt/ctrlz/deploy/compose/.env.domain-apply.lock` | `/etc/ctrlz/compose.env.domain-apply.lock` |
| Helper image | the pinned `busybox` digest | the local tag `ctrlz/busybox:<version>` that `release.yml` gives `caddy-init` |

`current` decides: the old tree stays seven days after a conversion, beside the release, and is then not what runs. The Compose
project (`ctrlz`), the service (`caddy`), the volume (`ctrlz_caddy_data`), the TLS directory and the snippets are the same in
both, so Caddy is found by its Compose labels and stopped and started as a container; no run needs a Compose file.

When the disk says neither (a `current` with no `compose.env`, a `compose.env` with no `current`, a `current` that leads
nowhere, neither tree), a run touches nothing, prints one line that begins `failed: cannot tell which layout this host is on`
with the reason, and exits 1. `--recover` is the exception: it starts the Caddy that a marker says this script stopped, because
a web server left down is worse than not knowing the layout.

### When it does nothing

- **The panel is being converted.** An adopt run is open when `/var/lib/ctrlz-ops/adopt.json` does not say that it finished
  (`finished_at` with a time, and `result` `adopted` or `reverted`), or when the boot rule
  `/etc/systemd/system/docker.service.d/ctrlz-adopt.conf` is there without the file. Every mode then logs `nothing done: ...`,
  calls no Docker, leaves a stop marker alone and does not arm the timer (the conversion stopped it on purpose). A timer run and
  `--recover` exit 0: the conversion takes minutes, it starts the timer itself while the run is still open, and a failed unit
  would be read as its own failure. It exits 1 when the run has been open for over a day, or when the file cannot be read.
  `--backup` and `--restore` exit 1.
- **A restore is open** (`restore.json` without a finishing time): the same, with exit 1 (0 for `--recover`).
- **Another command holds the host lock** (`/run/ctrlz-host.lock`: an upgrade, a restore, a backup, `domain-apply`). A run
  waits 120 s for it. A run that finds nothing to change goes on without it; a run that would stop, start or restart Caddy or
  write to the volume says `skipped: the host is busy` and exits 1. That includes the start of a Caddy that a stop marker names:
  the holder may have stopped the stack on purpose. The `--recover` that follows such a run as the unit's stop step leaves it
  alone too, while the lock is still held, and does nothing when a conversion or a restore was opened while it waited. Any
  other `--recover` (after a kill, after a boot) starts it whoever holds the host.

### What it touches

- **The TLS directory of the Caddy data volume** (`ctrlz_caddy_data`, directory `ctrlz-tls`): `<host>.caddy` snippets (one
  `tls <crt> <key>` line each) and `ctrlz-web-<14 digits>.crt/.key` pairs. That directory is writable by Caddy (uid 65532), the
  one process that faces the internet, so root never opens a path inside it: every read and write goes through a one-shot
  busybox container that runs as 65532 with no network, no capabilities and a read-only root. The helper image is the
  `caddy-init` image of the layout (table above), held by its stopped container, and nothing is ever pulled (no registry at run
  time).
- **Its own state**, `/var/lib/ctrlz-acme/production/`: lego's account and certificate copy, the throttle stamp
  (`last-issued`), the failure stamp (`last-failed`, which makes the next attempts back off 24 h, then 48 h, then 4 days) and
  the clock check stamp. Only the real CA on the real volume uses `production/`; every other run uses `staging/` or a
  directory it is given, and a test CA or a scratch volume is refused `production/` under any spelling.
- **The renew timer**: every production run starts `ctrlz-acme-renew.timer` again when it is not active, and the failure to
  do so is a failed run. The D82 install parks the timer while it replaces the stack; this makes sure it comes back.

It renews only a pair it installed itself. When a snippet names anything else (a certificate uploaded through the admin
dashboard that `domain-apply` installed), is missing, or the three snippets name different pairs, it does nothing and **exits 1**,
so `systemctl --failed` shows a renewal that did not happen. `CTRLZ_ACME_FIRST=1` asks for a first installation anyway (needed once
for the claim host, whose snippet did not exist before D82).

Exit status: 0 for "not due", for a finished renewal or reinstall and for a conversion under way (above); 1 for everything else
that means a renewal that is due could not be made, or was skipped. The journal tag is `ctrlz-acme`; it holds outcomes only, never a key, a token or an account
detail (lego's last error line is stripped of challenge tokens and ACME URLs first).

### Install

On the panel server, as root, after the `docker-compose.yml` stack is up and `goacme/lego` (the digest in the script) and the
`caddy-init` busybox image are on the host (the script pulls nothing):

```sh
install -m 700 -o root -g root deploy/host/ctrlz-acme-renew /usr/local/sbin/ctrlz-acme-renew
```

The three units are in `deploy/host/systemd/` and are installed from there, because the safety of the script depends on their
settings (a missing `ExecStopPost`, a `KillMode` other than `control-group` or a missing boot recovery leaves Caddy down after
a killed run):

```sh
install -m 644 -o root -g root deploy/host/systemd/ctrlz-acme-renew.service deploy/host/systemd/ctrlz-acme-renew.timer \
  deploy/host/systemd/ctrlz-acme-recover.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable ctrlz-acme-renew.timer ctrlz-acme-recover.service
```

- `ctrlz-acme-renew.service` runs the script once. Its stop step runs `--recover`, so a stop or a kill of a run starts Caddy
  again; its runtime directory (mode 0700, root only) holds the work directory, so a killed run leaves nothing behind; the stop timeout is
  long enough
  for that recovery.
- `ctrlz-acme-renew.timer` fires twice a day with a random delay of up to three hours and catches up a missed run.
- `ctrlz-acme-recover.service` runs `--recover` after boot, after Docker and the network (`network-online.target`), with a start timeout of 300 s. It starts Caddy when the marker exists, and starts the
  renew timer when it is enabled but not running (a run that was killed outright never got to).

The first order for the three names, as a transient unit with the same properties (the 360 s stop timeout is a safety setting: the cleanup puts the snippets back and starts Caddy again, with up to six tries; no `FORCE`: the old two-name copy does not
cover the claim host, so no throttle applies, and `FORCE` would turn the backoff off):

```sh
systemd-run --unit=ctrlz-acme-first --wait --collect --setenv=CTRLZ_ACME_FIRST=1 \
  --property=RuntimeDirectory=ctrlz-acme --property=RuntimeDirectoryMode=0700 --property=TimeoutStartSec=900 \
  --property=TimeoutStopSec=360 --property=KillMode=control-group \
  --property=ExecStopPost="/usr/local/sbin/ctrlz-acme-renew --recover" /usr/local/sbin/ctrlz-acme-renew; rc=$?
echo "rc=$rc"; journalctl -t ctrlz-acme --since "-10 min" --no-pager -o cat
```

### Getting a new version onto the panel server (before the conversion window)

A release tree carries this script under `deploy/host/`, but nothing installs it: `/usr/local/sbin/ctrlz-acme-renew` is copied by
hand. The version that knows both layouts must be there **before `ctrlz adopt`**, because the old version reads only
`/opt/ctrlz/deploy/compose/.env`, which is removed seven days after the conversion. Do it days before the window, not between
`adopt check` and the run, and not in a timer slot (03:00 and 15:00, each with up to three hours of delay; see
`systemctl list-timers ctrlz-acme-renew.timer`).

1. On the machine that has the repository, take the script from the commit of the release that the window installs, and note
   its sum: `git show <commit>:deploy/host/ctrlz-acme-renew | sha256sum`.
2. Copy that file to `/root/stage/` on the server (`/root/stage` is mode 0700). On the server compare `sha256sum` with step 1
   and run `bash -n` on it.
3. Keep the installed one for the way back: `cp -p /usr/local/sbin/ctrlz-acme-renew /root/stage/ctrlz-acme-renew.old`. The
   version installed until now has the sum `b67b1c5a3141d4fe2c324792bfebdd456277b3ef07f6155c86b5b84d876fa48f`.
4. `install -m 700 -o root -g root /root/stage/ctrlz-acme-renew /usr/local/sbin/ctrlz-acme-renew`.
5. Run it once: `systemctl start ctrlz-acme-renew.service`. Far from the renewal date the journal
   (`journalctl -t ctrlz-acme -n 5 -o cat`) says `not due`; `systemctl --failed` lists no `ctrlz-` unit and the timer is
   active. `layout` trouble shows here, days before it matters. `ctrlz adopt check`, `prepare` and `start` compare the installed
   script with the one in the release file byte for byte and refuse `renew_script_differs` until they are the same.
6. The units on the server do not match the files of any commit (read 2026-12-23): compare them with `deploy/host/systemd/`
   and install the repository's ones as below if the difference is not wanted.

The `goacme/lego` image is not part of a release. It stays on the host through the conversion; do not prune it.

### Settings (environment)

| Name | Meaning |
|---|---|
| `CTRLZ_ACME_FIRST=1` | accept a first installation: snippets that are missing or not ours do not skip the run |
| `CTRLZ_ACME_FORCE=1` | ignore "not due", the throttle and the backoff. Needs a decision: it also turns off the protection against Let's Encrypt's failed-validation limit |
| `CTRLZ_ACME_SERVER` | `letsencrypt` (default) or a directory URL of a test CA. Anything else is refused, and so is the directory URL of the real CA (the real CA is the word) |
| `CTRLZ_ACME_DIR` | lego state directory; defaults to `production/` for the real CA on the real volume and `staging/` otherwise |
| `CTRLZ_TLS_VOLUME` | the Docker volume, by name (a path is refused); only the default name is the live one. A scratch volume never orders from the real CA |
| `CTRLZ_ACME_ALLOW_UNTRUSTED_LIVE=1` | let a test CA install on the live volume (a certificate browsers do not trust); not for the timer |

### Rollback kit: `--backup` and `--restore`

```sh
ctrlz-acme-renew --backup /root/stage/tls-pre      # a directory that does not exist yet
ctrlz-acme-renew --restore /root/stage/tls-pre
```

`--backup DIR` copies the files this script writes (the `*.caddy` snippets and the `ctrlz-web-*` pairs, and nothing else: an
uploaded certificate of `domain-apply` is left alone) out of the TLS directory into a new root-only directory. `--restore DIR`
puts exactly that state back and removes every file of those names that `DIR` does not hold, pairs first and snippets last, then
reads the volume again and compares. It refuses an empty backup, a foreign file name, a link, and a directory that is not owned
by root and closed to group and others. It also refuses, before it writes anything, a snippet that names a file that neither the
backup nor the volume would hold after the restore: a snippet of `domain-apply` for an uploaded pair that `domain-apply --prune`
removed since the backup would otherwise make Caddy fail to load its TLS configuration on the restart that follows. Both take
the run lock and the `domain-apply` lock, so neither a timer run nor an admin's save can write while they copy or put back (a
restore would otherwise let a prune delete a pair before its snippet is back), and both go through the uid 65532 helper, so a
link planted in the volume cannot make root read or write a path outside it. Neither touches Caddy, except that a call that
wins the lock while a killed run's stop marker is still there starts Caddy first, as `--recover` would, but never touches the
renew timer (the D82 install parks it on purpose while it takes the kit): restart Caddy yourself after a restore, and start the
timer when the install is over.

`--backup` builds the kit in `DIR.partial.<pid>` and renames it to `DIR` only after the last file is copied, so a run that is
cut off (an ssh drop, a signal) never leaves a directory under the kit's name that looks complete; delete the leftover
`*.partial.*` directory and run `--backup` again. A trailing slash on `DIR` is dropped, and the partial name is never reused: if an entry is there already, the run stops. `--restore` refuses a directory with `.partial.` in its name.

After a rollback of the panel to the layout before D82, put the old script back too (it does not know `CLAIM_HOST`), together
with the snippets of the same backup.

### Removing it once the panel has taken over

Only once the Certificates page shows the panel, admin and claim page hosts each serving a certificate the panel issued (p6-ops
5.11). `domain-apply.sh` turns the renew timer off by itself at that point; the script, its units and its state stay until a person
removes them. After removing them there is no way back to the script short of installing it again, and its account key goes with the state.

Going back is not only a matter of the records. While a certificate the panel issued is valid, the hourly `domain-apply.sh --certs-only`
run keeps writing its snippets over the script's and turns `ctrlz-acme-renew.timer` off, and an issued certificate cannot be retired.
To go back before it ends: take the records away (below), `systemctl disable --now ctrlz-cert-apply.timer`, run the script with
`CTRLZ_ACME_FIRST=1` (the first order under "Install"), then `systemctl enable --now ctrlz-acme-renew.timer`. `ctrlz upgrade` turns the
hourly run on again and `domain-apply.sh` by hand serves the panel's certificate again: repeat the steps after either. Once every issued
certificate of these hosts has ended, `systemctl enable --now ctrlz-cert-apply.timer`.

The script renews over HTTP-01, which the CAA records forbid, so going back needs the records taken away, in this order only:
both switches off, the three `_acme-challenge` CNAME records removed, their TTL waited out with no card showing one as seen or as pointing elsewhere, and then the CAA records. A CNAME that
stands without the CAA records lets whoever holds a node get a certificate of that host from any authority.

To remove the script:

```sh
systemctl disable --now ctrlz-acme-renew.timer ctrlz-acme-recover.service
rm /etc/systemd/system/ctrlz-acme-renew.service /etc/systemd/system/ctrlz-acme-renew.timer \
  /etc/systemd/system/ctrlz-acme-recover.service
systemctl daemon-reload
rm /usr/local/sbin/ctrlz-acme-renew
rm -r /var/lib/ctrlz-acme
```

### How it relates to `scripts/domain-apply.sh`

`domain-apply.sh` (spec p4-nodes 10.4) is the admin's tool: after the admin saves a new panel host, admin host or zone, or
uploads a certificate, it writes the pairs and snippets into the same TLS directory and recreates the stack. This script is the
renewal of the one public certificate and shares that directory, so the two agree on rules:

- both take the host lock `/run/ctrlz-host.lock` first, and then the lock beside the settings file of the layout (table above;
  this script waits up to 120 s for each, so a recreate of Caddy and
  an issuance never race for port 80, and `domain-apply --prune` never deletes a pair that no snippet names yet);
- `domain-apply` keeps whatever the snippets of the served hosts name, so the pair this script installed survives its prune, and
  a host with no uploaded certificate keeps a snippet that is exactly this script's one line (with its pair on disk) instead of
  losing it to Caddy's private CA; an uploaded certificate for the host replaces it;
- an uploaded certificate rewrites that host's snippet, which this script then reads as "not ours" and leaves alone (exit 1,
  loudly); a later `CTRLZ_ACME_FIRST=1` run hands the host back to Let's Encrypt;
- both read the host names from the settings file of the layout; this script accepts only a key that stands on exactly one plain
  `KEY=value` line,
  because Compose reads the last one, and also keys written in exported form and quoted values, and a name Caddy does not serve would never pass the handshake.

### Checks

`test/` holds the checks. The first three need no live host; the Go test `TestAcmeRenewScriptChecks` of `internal/lint` runs
them on Linux, so CI judges them. The last one needs a server and is started by hand.

```sh
bash deploy/host/test/acme-args-test.sh     # arguments, refusals, timer re-arm against a stub; no Docker
bash deploy/host/test/acme-fault-test.sh    # the stop marker of a reinstall and the half-written snippets, one function at a time against stubs; no Docker
bash deploy/host/test/acme-layout-test.sh   # the whole script in both layouts, the undecidable and the conversion cases, runs cut by TERM and KILL; a copy of the script against a scratch tree, stubs for docker, systemctl and flock; no Docker
bash deploy/host/test/acme-volume-test.sh   # backup, restore and the skip paths on a scratch Docker volume (root, Docker)
```

The volume test refuses the name of the live volume and removes its scratch volume. No check reaches a real CA or a real Caddy:
lego, the real `docker stop` and `start` of Caddy and the volume scripts inside the helper are exercised by the volume test, by
the first order and by the renewals on a server.

# The host layer of the old panel

The live panel runs a development layout with a host layer that was made by hand and is in no release. This directory is a copy of
that layer, so that a lab can build the old panel and prove `ctrlz adopt` against it (`docs/specs/p7-panel-convert.md`, section 11).
`../old-layout.sh` installs it on a CI runner. `files.sh` lists where each file goes, its mode and, for a file that is the server's
byte for byte, the SHA-256 the server's file had on 2026-12-23.

This repository is public: no address, router or MAC of a server is in these files. `%%NAME%%` stands for one, and
`old-layout.sh` fills it. For the same reason no hash of a server's file that held an address is written here: the text around a
placeholder is known, so such a hash can be searched for the values. Those hashes are kept with the private readings.

## What each file is

| File | What it is |
|---|---|
| `ctrlz-firewall-check`, `nftables.conf` | The server's files, byte for byte |
| `fw-load`, `firewall-fallback.nft` | **Reconstructed in one comment.** The server's files; a comment that said what else that host runs was made general. Every line that is executed is the server's |
| `ctrlz-firewall-boot.service`, `ctrlz-firewall.service`, `ctrlz-firewall-check.service`, `ctrlz-firewall.timer` | The server's files, byte for byte |
| `docker-dropin-ctrlz-firewall.conf`, `tmpfiles-ctrlz-firewall.conf` | The server's files, byte for byte |
| `README-firewall` | **Reconstructed.** The server's notes, with placeholders for the two interface names and without what they say about points still open on the server. Nothing executes it. The exact text and its hash are with the private readings |
| `chrony-nodes.d/*.conf` | The server's one `allow` line each, with a placeholder |
| `firewall.nft` | **Reconstructed in part.** A copy of an earlier state of the file, with placeholders, plus the two rules added later to each forward chain (TCP 53 to the nodes' DNS and free addresses, TCP 443 to their proxy addresses). The rules of both tables are those of an `nft` listing of the loaded tables taken after the last change. The text of the file is not: it differs from the server's by more than the two added rules, and sentences of two comments about what the IP-options drop does not cover were taken out on purpose |
| `chrony.conf` | **Reconstructed in its comments.** The directives are those read on 2026-12-23 (`panel-chrony-and-old-copies.txt`); the comment lines were not read |
| `compose.env` | **Reconstructed.** The 51 keys and their order as they were read; the values are those of `.env.example` and `profiles/small.env` of commit `09ed8b57` |

`firewall.nft` with the server's values filled in and without the two added rules differs from the earlier copy only in two
comments, whose sentences about what the IP-options drop does not cover were taken out on purpose.

## To read on the server before the night

The conversion has to be tried against what the server really holds, so these are read, compared with this directory and, where
they differ, brought here first (spec 14). None of them holds a secret. The filled files are then compared with the server's
hashes in the private readings.

1. `/etc/ctrlz/firewall.nft`: its text. Then this `firewall.nft`, filled with the server's values, can have the server's hash.
2. `/etc/chrony/chrony.conf`: its comment lines, the one thing of it that was not read.
3. `/opt/ctrlz/deploy/compose/.env`: its values.
4. `/etc/chrony/ctrlz-sources.d/`: whether it holds a source file. The reading did not list it.
5. `/etc/systemd/system/chrony.service.d/`: whether `deploy/chrony/ctrlz-nts-started.conf` is installed there, and its text. The
   reading did not list it, a kept copy on the server suggests that it was installed, and the design of the conversion names no drop-in
   of chrony among the host files.
6. The three `ctrlz-acme-*` units: their hashes match no version in the repository. They are not part of this directory.
7. The owner and mode of `/etc/nftables.conf`, `/etc/chrony/ctrlz-nts`, `/srv/ctrlz/*` and `deploy/compose/.env.domain-apply.lock`:
   the script takes them from the documentation of the old layout.

## Where a runner differs from the server

- The two dashboards are a stand-in (`../web-standin.mjs`): the real images need the HeroUI token.
- One network card. The private one is a name in the rules with no device behind it, and the node addresses are of the documentation
  ranges until a lab passes its own in a values file.
- Docker and the kernel are the runner image's, not the server's.
- `/etc/ctrlz/trust` is empty and there is no netplan file.
- The renewal of the web certificate is this repository's `deploy/host/ctrlz-acme-renew` and its three units, not what the server
  has installed. The timer is enabled and active with a drop-in that lets it fire only in 2099, so no runner orders a certificate.
  The script checks that a run reads this tree as the old layout and that `--recover` starts a stopped Caddy.
- `ctrlz-firewall.timer` compares against listings written by the script, as `fw-tools.sh confirm` of the server writes them.
  `fw-tools.sh` itself is not installed.

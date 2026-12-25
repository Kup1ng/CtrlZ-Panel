# shellcheck shell=sh
# The hand-made host layer of the live panel (spec p7-panel-convert 11). old-layout.sh sources this file and installs what it lists;
# internal/lint/adoptlab_test.go holds the files to it. One line per installed file:
#
#   name in this directory, where it goes, mode, what the repository holds, SHA-256 of the file on the server on 2026-12-23
#
# The hash is written for an exact file only, and "-" for every other. This repository is public, and the server's hash of a text
# with placeholders would give the placeholders away: a file of one line with one address has few enough values to try them all.
# The hashes of the other files are kept with the private readings of the server, outside this repository.
#
# What the repository holds:
#   exact          the server's file, byte for byte (its SHA-256 is the one written here)
#   template       the server's text with %%NAME%% in place of every address, router and MAC
#   reconstructed  a text that is partly or wholly written anew; README.md says what to read on the server before the night
HOST_FILES='
fw-load                              /usr/local/lib/ctrlz/fw-load                                  0755 reconstructed -
firewall-fallback.nft                /usr/local/lib/ctrlz/firewall-fallback.nft                    0644 reconstructed -
nftables.conf                        /usr/local/lib/ctrlz/nftables.conf                            0755 exact         2167e899e285fa1646b0ca7580abf8b2da7e98c0d99c2a87a477c29286826611
nftables.conf                        /etc/nftables.conf                                            0755 exact         2167e899e285fa1646b0ca7580abf8b2da7e98c0d99c2a87a477c29286826611
ctrlz-firewall-check                 /usr/local/sbin/ctrlz-firewall-check                          0750 exact         d500eb5a84a179b58815a125a96a42f0df5f7f6671d2e6d19cafa6e8268bb60a
ctrlz-firewall-boot.service          /etc/systemd/system/ctrlz-firewall-boot.service               0644 exact         bd81d0420cfd9dc39f0f205b75eeb3832d7bbbe83ac8d446094d62fa43eea1ca
ctrlz-firewall.service               /etc/systemd/system/ctrlz-firewall.service                    0644 exact         116e58c7426866349a9ba82e98d1344cbc4af869880385be7e65abb10c8faa41
ctrlz-firewall-check.service         /etc/systemd/system/ctrlz-firewall-check.service              0644 exact         a26b98490a2735f229e268d218990039282815ab565fb780f90cb4753617b274
ctrlz-firewall.timer                 /etc/systemd/system/ctrlz-firewall.timer                      0644 exact         275dfa2641b53dd386850796e9f641c45fe21d9d75fe542616f3eb0ce7fffdd2
docker-dropin-ctrlz-firewall.conf    /etc/systemd/system/docker.service.d/ctrlz-firewall.conf      0644 exact         44f7994ca7fc035c8ce59d422e42c4f1e965f8bbf4c51600e32991b87792b773
tmpfiles-ctrlz-firewall.conf         /etc/tmpfiles.d/ctrlz-firewall.conf                           0644 exact         851acdd06f31abcc945cda3e1ed1b5abe72204bcb782cff5bd325cde641c1101
README-firewall                      /etc/ctrlz/README-firewall                                    0644 reconstructed -
firewall.nft                         /etc/ctrlz/firewall.nft                                       0644 reconstructed -
chrony.conf                          /etc/chrony/chrony.conf                                       0644 reconstructed -
chrony-nodes.d/test-node-1.conf         /etc/chrony/ctrlz-nodes.d/test-node-1.conf                 0644 template      -
chrony-nodes.d/test-node-1-private.conf /etc/chrony/ctrlz-nodes.d/test-node-1-private.conf         0644 template      -
chrony-nodes.d/test-node-3.conf         /etc/chrony/ctrlz-nodes.d/test-node-3.conf                 0644 template      -
chrony-nodes.d/test-node-3-private.conf /etc/chrony/ctrlz-nodes.d/test-node-3-private.conf         0644 template      -
'

# The secret files that the server holds and that gen-secrets.sh of the old tree does not know: leftovers of earlier layouts.
# old-layout.sh makes them, so that the fixture holds what the server holds, and a conversion has to carry them.
LEFTOVER_SECRETS='clickhouse_password proof_key'

# The names of the 47 secret files of the server (/opt/ctrlz/secrets). gen-secrets.sh of the old tree and the `keys derive` it
# runs make all of them but LEFTOVER_SECRETS.
SECRET_NAMES='acme_key acme_key_pub block_root_key catalog_key catalog_key_pub clickhouse_api_password clickhouse_ingest_password
clickhouse_janitor_password clickhouse_migrator_password clickhouse_password clickhouse_preview_password egress_proxy hub_tls_key
kek_admin_mac kek_admin_totp kek_auth_mac kek_cert_wrap kek_doh_token kek_invite_sign kek_otp_delivery kek_root kek_sms_cred
kek_user_totp node_ca_key node_ca_pem pg_admin_password pg_compiler_password pg_domain_apply_password pg_hub_password
pg_keytool_password pg_migrator_password pg_superuser_password pg_tenant_password pg_worker_password policy_key policy_key_pub
proof_key pub_invite_sign spool_key spool_key_prev valkey_password_admin valkey_password_api web_intake_key web_intake_pub
wildcard_intake_key wildcard_intake_pub zone_ca_key'

# Signed bundles and root.json

On the panel server the bundles live in `/srv/ctrlz/bundles/` (p6-ops 3.3), not in this directory of the release tree, which an upgrade replaces.
It is mounted at the same path into `worker` (read-write: the worker imports and stores bundles there), and read-only into `hub` and `admin`
(spec P4 3.3), which open it through one `os.Root`. This directory stays for a development checkout and holds nothing a container reads.

- `root.json` is the signed `Root` made by `ctrlz root init` on the offline signing machine. It is a public file, but it is the trust anchor of every new node, so it does not live in a directory the worker writes: on the panel server it is `/etc/ctrlz/trust/root.json` (p6-ops 3.3, 4.2), read-only in every container.
- `<kind>/<version>/` holds a bundle that `ctrlz root sign-manifest` signed offline (manifest, signatures, files).

Nothing here is a secret. On a host that ran the stack before P6, move the `<kind>/<version>/` directories of the old `deploy/bundles/` to `/srv/ctrlz/bundles/`
(owner 65532, mode 0755) and `root.json` to `/etc/ctrlz/trust/` (owner root, mode 0644).

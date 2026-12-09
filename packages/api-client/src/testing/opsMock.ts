import {
  BUNDLE_KINDS,
  DATA_BUNDLE_KINDS,
  ROLLBACK_BUNDLE_KINDS,
  UPDATE_CLASSES,
  UPLOAD_CHUNK_BYTES,
  UPLOAD_MAX_BYTES,
  type AcmeOrderRow,
  type AcmeSettings,
  type AcmeSettingsPut,
  type BundleKind,
  type BundleRow,
  type BundleUpload,
  type CertificateRow,
  type NodeBundles,
  type RevokeReason,
  type TrustView,
  type UpdateRow,
} from "../admin/hooks/opsTypes.ts";
import {acmeSettingsFixture, bundlesFixture, certificatesFixture, nodeBundlesFixture, ordersFixture, trustFixture, updatesFixture} from "./opsFixtures.ts";
import {errorBody} from "./fixtures.ts";
import type {MockCall, MockHandler, MockKey, MockReply} from "./mock.ts";

// The mock of every P6 operations route of p6-ops 10.1, for the e2e specs in mock mode (spec 17.1) and for the unit tests. Like the node mock it is a
// small model, not a copy of the routes: it keeps the updates, the bundles, one upload, the trust view, the ACME settings, the certificates and
// the orders in memory and answers each route from them with the refusals the document names, so a page can be driven through a whole flow.
// The rules it keeps are the ones a page shows:
//   - a write needs the fresh TOTP window only when `state.freshRequired` is set (the window opens on `POST /auth/totp/fresh`);
//   - `certificate` has no switch of its own (`class_fixed`) and no fetch (`class_offline_only`); a class with no online source has no fetch either;
//   - `:activate` takes a staged row of a binary kind only (a data kind is `kind_refused` 422, any other state `bundle_state` 409), `:rollback` an active row
//     of a kind with an importer that has a previous row; the statuses are the ones of httpx/errors.go (`kind_refused` 422, `upload_too_large` 413);
//   - one open upload per admin (`upload_open`), 1 byte to 256 MiB, chunks in order, and a finish only after the last one;
//   - an issued row is revoked for any reason, an uploaded one for `key_compromise` only, and `key_compromise` takes every row of the holder.
// The routes that O13 has not built are the reason for this file: it is the only server these pages have until then.

export type OpsMockState = {
  updates: UpdateRow[];
  bundles: BundleRow[];
  upload: BundleUpload | null;
  /** Reads of the finished upload that still answer `received` before it settles to `taken` (or `failed` with `uploadError`). */
  uploadChecksLeft: number;
  uploadError: BundleUpload["error_code"] | null;
  trust: TrustView;
  acme: AcmeSettings;
  certificates: CertificateRow[];
  orders: AcmeOrderRow[];
  nodeBundles: NodeBundles;
  /** Nodes that are not `active`: a fetch for one answers `node_state`. */
  inactiveNodes: string[];
  /** The live zone of the domain, for `zone_not_live` and `domain_not_set`. Empty means the domain is not set. */
  zone: string;
  freshRequired: boolean;
  fresh: boolean;
  /** The writes the mock took, in order, as `"METHOD /path"`. */
  writes: string[];
  /** The chunk numbers the mock received, in order, for the upload. */
  chunks: number[];
};

const fail = (status: number, code: string): MockReply => ({status, body: errorBody(code)});
/** The statuses of the real routes (httpx/errors.go): a kind the route does not take is 422, an upload past the cap is 413. */
const kindRefused = (): MockReply => fail(422, "kind_refused");
const ok = (body: unknown, status = 200): MockReply => ({status, body});
/** The segment of the path at `index` with a `:verb` suffix cut off: `/bundles/abc:activate` gives `abc`. */
const idOf = (call: MockCall, index = 2): string => call.path.split("/")[index]!.split(":")[0]!;

let made = 0;
const newId = () => `00000000-0000-4000-8000-${String(800_000 + ++made).padStart(12, "0")}`;

export function opsMockState(over: Partial<OpsMockState> = {}): OpsMockState {
  return {
    updates: updatesFixture(),
    bundles: bundlesFixture(),
    upload: null,
    uploadChecksLeft: 1,
    uploadError: null,
    trust: trustFixture(),
    acme: acmeSettingsFixture(),
    certificates: certificatesFixture(),
    orders: ordersFixture(),
    nodeBundles: nodeBundlesFixture(),
    inactiveNodes: [],
    zone: "dns.example.ir",
    freshRequired: false,
    fresh: false,
    writes: [],
    chunks: [],
    ...over,
  };
}

const CAA_FRESH_MS = 24 * 3_600_000;
const FETCH_KINDS: readonly BundleKind[] = ["node", "xray", "unbound", "os_debs"];

export function createOpsMock(initial: Partial<OpsMockState> = {}): {state: OpsMockState; handlers: Record<MockKey, MockHandler>} {
  const state = opsMockState(initial);

  const write =
    (key: string, run: (call: MockCall) => MockReply): MockHandler =>
    (call) => {
      if (state.freshRequired && !state.fresh) return fail(403, "totp_fresh_required");
      const reply = run(call);
      if ((reply.status ?? 200) < 400) state.writes.push(key);
      return reply;
    };

  const bundle = (id: string) => state.bundles.find((b) => b.id === id);
  const certificate = (id: string) => state.certificates.find((c) => c.id === id);
  const hostOf = (kind: "panel" | "admin") => state.acme.hosts.find((h) => h.kind === kind);

  const handlers: Record<string, MockHandler> = {
    "POST /auth/totp/fresh": () => {
      state.fresh = true;
      return ok({fresh_until: "2099-01-01T00:00:00Z"});
    },

    // ---- updates -------------------------------------------------------------------------------------------------------------------
    "GET /updates": () => ok({items: state.updates}),
    "PUT /updates/{class}": write("PUT /updates/{class}", (call) => {
      const cls = idOf(call);
      if (!(UPDATE_CLASSES as readonly string[]).includes(cls)) return fail(404, "not_found");
      if (cls === "certificate") return fail(409, "class_fixed");
      const row = state.updates.find((u) => u.class === cls)!;
      row.enabled = (call.body as {enabled: boolean}).enabled;
      row.state = row.enabled ? (row.last_ok_at ? "ok" : "never") : "off";
      return ok(row);
    }),
    "POST /updates/{class}:fetch": write("POST /updates/{class}:fetch", (call) => {
      const cls = idOf(call);
      const row = state.updates.find((u) => u.class === cls);
      if (!row) return fail(404, "not_found");
      if (cls === "certificate" || !row.online) return fail(409, "class_offline_only");
      row.last_try_at = new Date().toISOString();
      return {status: 202};
    }),

    // ---- bundles -------------------------------------------------------------------------------------------------------------------
    "GET /bundles": (call) => {
      const kind = call.query.get("kind");
      const rows = state.bundles.filter((b) => !kind || b.kind === kind);
      const limit = Math.min(Number(call.query.get("limit")) || 50, 100);
      const from = Number(call.query.get("cursor")) || 0;
      return ok({items: rows.slice(from, from + limit), ...(from + limit < rows.length ? {next_cursor: String(from + limit)} : {})});
    },
    "POST /bundles/{id}:activate": write("POST /bundles/{id}:activate", (call) => {
      const row = bundle(idOf(call));
      if (!row) return fail(404, "not_found");
      // The real route checks the kind first: a data kind is activated by its importer when it is staged (O13-r2-1).
      if ((DATA_BUNDLE_KINDS as readonly string[]).includes(row.kind)) return kindRefused();
      if (row.state !== "staged") return fail(409, "bundle_state");
      for (const other of state.bundles) {
        if (other.kind === row.kind && other.state === "active") other.state = "previous";
      }
      row.state = "active";
      row.activated_at = new Date().toISOString();
      return {status: 202};
    }),
    "POST /bundles/{id}:rollback": write("POST /bundles/{id}:rollback", (call) => {
      const row = bundle(idOf(call));
      if (!row) return fail(404, "not_found");
      if (!(ROLLBACK_BUNDLE_KINDS as readonly string[]).includes(row.kind)) return kindRefused();
      const previous = state.bundles.find((b) => b.kind === row.kind && b.state === "previous");
      if (row.state !== "active" || !previous) return fail(409, "bundle_state");
      row.state = "staged";
      previous.state = "active";
      return {status: 202};
    }),

    // ---- the page upload -----------------------------------------------------------------------------------------------------------
    "GET /bundle-uploads": () => {
      const up = state.upload;
      if (!up) return {status: 204};
      // A finished upload is "received" for a read or two, then the worker has taken it.
      if (up.state === "received") {
        if (state.uploadChecksLeft > 0) state.uploadChecksLeft -= 1;
        else if (state.uploadError) state.upload = {...up, state: "failed", error_code: state.uploadError};
        else {
          const made = {id: newId(), kind: "geoip" as const, version: 10, origin: "upload" as const, signer: "offline" as const, size_bytes: up.size_bytes, state: "staged" as const, built_at: new Date().toISOString()};
          state.bundles.unshift(made);
          state.upload = {...up, state: "taken", bundle_id: made.id};
        }
      }
      return ok(state.upload);
    },
    "POST /bundle-uploads": write("POST /bundle-uploads", (call) => {
      const body = call.body as {size_bytes: number; sha256: string};
      if (state.upload && state.upload.state === "open") return fail(409, "upload_open");
      if (!Number.isInteger(body.size_bytes) || body.size_bytes < 1 || !/^[0-9a-f]{64}$/.test(body.sha256)) return fail(422, "validation_failed");
      if (body.size_bytes > UPLOAD_MAX_BYTES) return fail(413, "upload_too_large");
      state.chunks = [];
      state.upload = {id: newId(), size_bytes: body.size_bytes, sha256: body.sha256, next_chunk: 0, state: "open", created_at: new Date().toISOString()};
      state.uploadChecksLeft = 1;
      return ok({id: state.upload.id, chunk_bytes: UPLOAD_CHUNK_BYTES}, 201);
    }),
    "PUT /bundle-uploads/{id}/chunks/{n}": write("PUT /bundle-uploads/{id}/chunks/{n}", (call) => {
      const up = state.upload;
      if (!up || up.id !== idOf(call) || up.state !== "open") return fail(404, "not_found");
      const n = Number(call.path.split("/")[4]);
      if (n !== up.next_chunk) return fail(409, "chunk_order");
      state.chunks.push(n);
      up.next_chunk += 1;
      return ok({next_chunk: up.next_chunk});
    }),
    "POST /bundle-uploads/{id}:finish": write("POST /bundle-uploads/{id}:finish", (call) => {
      const up = state.upload;
      if (!up || up.id !== idOf(call) || up.state !== "open") return fail(404, "not_found");
      if (up.next_chunk < Math.ceil(up.size_bytes / UPLOAD_CHUNK_BYTES)) return fail(409, "chunk_order");
      up.state = "received";
      return {status: 202};
    }),
    "DELETE /bundle-uploads/{id}": write("DELETE /bundle-uploads/{id}", (call) => {
      if (!state.upload || state.upload.id !== idOf(call)) return fail(404, "not_found");
      state.upload = null;
      return {status: 204};
    }),

    // ---- a node's versions ---------------------------------------------------------------------------------------------------------
    "GET /nodes/{id}/bundles": () => ok(state.nodeBundles),
    "POST /nodes/{id}/bundles:fetch": write("POST /nodes/{id}/bundles:fetch", (call) => {
      const body = call.body as {kind: BundleKind; version: number};
      if (!(BUNDLE_KINDS as readonly string[]).includes(body.kind) || !FETCH_KINDS.includes(body.kind)) return kindRefused();
      if (state.inactiveNodes.includes(idOf(call))) return fail(409, "node_state");
      const row = state.bundles.find((b) => b.kind === body.kind && b.version === body.version);
      if (!row || (row.state !== "staged" && row.state !== "active")) return fail(409, "bundle_state");
      const at = state.nodeBundles.items.find((i) => i.kind === body.kind);
      if (at) {
        at.wanted = body.version;
        at.fetch_state = "fetching";
      } else state.nodeBundles.items.push({kind: body.kind, wanted: body.version, fetch_state: "fetching"});
      return {status: 202};
    }),

    // ---- trust ---------------------------------------------------------------------------------------------------------------------
    "GET /trust": () => ok(state.trust),

    // ---- ACME ----------------------------------------------------------------------------------------------------------------------
    "GET /settings/acme": () => ok(state.acme),
    "PUT /settings/acme": write("PUT /settings/acme", (call) => {
      const body = call.body as AcmeSettingsPut;
      const now = Date.now();
      if (body.ca === "zerossl" && !body.eab && !state.acme.accounts.find((a) => a.ca === "zerossl")?.eab_set) return fail(422, "acme_eab_needed");
      for (const kind of ["panel", "admin"] as const) {
        if (!(kind === "panel" ? body.auto_panel : body.auto_admin)) continue;
        if (body.ca !== "letsencrypt") return fail(422, "caa_ca");
        const seen = hostOf(kind)?.caa_seen_at;
        if (!seen || now - Date.parse(seen) > CAA_FRESH_MS) return fail(422, "caa_not_seen");
      }
      state.acme.enabled = body.enabled;
      state.acme.ca = body.ca;
      state.acme.auto_panel = body.auto_panel;
      state.acme.auto_admin = body.auto_admin;
      // The CA's directory is read while its account is `new`, and the terms link appears (5.2). The keys are write-only: only the fact is kept.
      for (const account of state.acme.accounts) {
        if (account.ca === body.ca || account.ca === "letsencrypt_staging") {
          if (account.state === "new") {
            account.state = "terms";
            account.terms_url = `https://ca.example.org/terms/${account.ca}.pdf`;
          }
        }
        if (account.ca === "zerossl" && body.eab) account.eab_set = true;
      }
      return ok(state.acme);
    }),
    "POST /acme/accounts/{ca}:accept-terms": write("POST /acme/accounts/{ca}:accept-terms", (call) => {
      const account = state.acme.accounts.find((a) => a.ca === idOf(call, 3));
      if (!account) return fail(404, "not_found");
      if ((call.body as {terms_url: string}).terms_url !== account.terms_url) return fail(409, "terms_changed");
      account.accepted = true;
      account.state = "ready";
      return ok(account);
    }),
    "POST /acme/accounts/{ca}:deactivate": write("POST /acme/accounts/{ca}:deactivate", (call) => {
      const account = state.acme.accounts.find((a) => a.ca === idOf(call, 3));
      if (!account) return fail(404, "not_found");
      if (account.state === "new" || account.state === "terms") return fail(409, "acme_not_ready");
      account.deactivate_requested = true;
      return {status: 202};
    }),
    "GET /acme/orders": () => ok({items: state.orders}),

    // ---- certificates --------------------------------------------------------------------------------------------------------------
    "GET /certificates": () => ok({items: state.certificates}),
    "POST /certificates:issue": write("POST /certificates:issue", (call) => {
      const body = call.body as {kind: "wildcard" | "panel" | "admin"; purpose: "issue" | "test"; zone?: string};
      if (body.purpose === "test" && body.kind !== "wildcard") return fail(422, "test_wildcard_only");
      if (body.kind === "wildcard") {
        if (!state.zone) return fail(409, "domain_not_set");
        if (body.zone !== state.zone) return fail(409, "zone_not_live");
      }
      const staging = state.acme.accounts.find((a) => a.ca === "letsencrypt_staging");
      const chosen = state.acme.accounts.find((a) => a.ca === state.acme.ca);
      if (body.purpose === "test" ? staging?.state !== "ready" : !state.acme.enabled || chosen?.state !== "ready") return fail(409, "acme_not_ready");
      const names = body.kind === "wildcard" ? [state.zone, `*.${state.zone}`, `*.verify.${state.zone}`] : [hostOf(body.kind)?.host ?? ""];
      if (state.orders.some((o) => o.kind === body.kind && (o.purpose === "test") === (body.purpose === "test") && ["queued", "presenting", "validating", "waiting_node"].includes(o.state))) return fail(409, "order_open");
      if (body.kind !== "wildcard") {
        if (!(body.kind === "panel" ? state.acme.auto_panel : state.acme.auto_admin)) return fail(409, "auto_off");
        const seen = hostOf(body.kind)?.caa_seen_at;
        if (!seen || Date.now() - Date.parse(seen) > CAA_FRESH_MS) return fail(409, "caa_not_seen");
      }
      state.orders.unshift({id: newId(), kind: body.kind, purpose: body.purpose, names, state: "queued", created_at: new Date().toISOString(), nodes: []});
      return {status: 202};
    }),
    "POST /certificates/{id}:revoke": write("POST /certificates/{id}:revoke", (call) => {
      const row = certificate(idOf(call));
      if (!row || row.state !== "active") return fail(404, "not_found");
      const reason = (call.body as {reason: RevokeReason}).reason;
      if (row.source === "uploaded" && reason !== "key_compromise") return fail(409, "revoke_uploaded");
      if (row.revocation && !row.revocation.done_at) return fail(409, "revoke_open");
      const sameHolder = (r: CertificateRow) => (row.kind === "wildcard" ? r.kind === "wildcard" : r.kind === "panel" || r.kind === "admin");
      const taken = reason === "key_compromise" ? state.certificates.filter((r) => r.state === "active" && sameHolder(r)) : [row];
      for (const r of taken) r.revocation = {reason};
      return ok({ids: taken.map((r) => r.id)}, 202);
    }),
    "POST /certificates/{id}:retire": write("POST /certificates/{id}:retire", (call) => {
      const row = certificate(idOf(call));
      if (!row || row.state !== "active") return fail(404, "not_found");
      row.state = "retired";
      return {status: 204};
    }),
  };

  return {state, handlers: handlers as Record<MockKey, MockHandler>};
}


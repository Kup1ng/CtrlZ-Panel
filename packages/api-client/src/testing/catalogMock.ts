import type {
  CatalogRequestRow,
  CatalogStatus,
  CoverageView,
  DomainEdit,
  FilterRow,
  GeoipView,
  ListEdit,
  ListName,
  ListRow,
  OverrideRow,
  RevisionDetail,
  RevisionRow,
  ServiceCreate,
  ServiceDetail,
  ServiceDomain,
  ServicePatch,
  ServiceRow,
  SourceRow,
  VersionDetail,
  VersionSummary,
} from "../admin/hooks/catalogTypes.ts";
import {LIST_NAMES} from "../admin/hooks/catalogTypes.ts";
import {
  CATEGORY_FIXTURES,
  coverageFixture,
  filtersFixture,
  geoipFixture,
  listFixture,
  LOGO_SLUGS,
  overridesFixture,
  revisionDetailsFixture,
  revisionsFixture,
  servicesFixture,
  sourcesFixture,
  statusFixture,
  versionDetailFixture,
  domainFixture,
} from "./catalogFixtures.ts";
import {errorBody} from "./fixtures.ts";
import type {MockCall, MockHandler, MockKey, MockReply} from "./mock.ts";

// The mock of every P6 catalogue route of p6-catalog 15.1, for the e2e specs in mock mode (spec 17.1) and for the unit tests. Like the operations mock it
// is a small model and not a copy of the routes: it keeps the sources, the revisions, the versions, the services with their domains, the three lists,
// the overrides and the requests in memory and answers each route from them with the refusals the spec names, so a page can be driven through a whole
// flow. The rules it keeps are the ones a page shows:
//   - a write needs the fresh TOTP window only when `state.freshRequired` is set (the window opens on `POST /auth/totp/fresh`);
//   - the `base` source cannot be switched off (`source_required`); a decision is for a `held` revision (`accept`, `reject`) or a `rejected` one
//     (`reopen`) and any other state is `revision_state`; the same request twice while the first waits is `request_running`;
//   - a restore of a source that only a person may restore (6.5, last row) names the accepted revision it replaces, and a different one is `revision_state`;
//     with nothing to go back to the answer is `nothing_to_restore`;
//   - a service domain is refused for the reasons of 15.1 (`domain_refused` with the reason in the first field), a domain under `.ir` of a service that is not
//     Iranian is `iranian_name`, a slug that is taken is `slug_taken`, an unknown logo `logo_unknown`; the `add` override of a service is `service_permanent`;
//   - a list pattern has two labels at least (`pattern_invalid`), `no-redirect` takes none under `.ir` (`tld_rule`) and none that covers a base domain of a service
//     that is not Iranian (`covers_service`); a removal of a row an Iranian service gives is `iranian_name`.
// A request is `queued`, then `running` at its first read, then `done` (or `failed` with `requestError`) at its second.

export type CatalogMockState = {
  status: CatalogStatus;
  sources: SourceRow[];
  revisions: RevisionRow[];
  revisionDetails: Record<string, RevisionDetail>;
  versions: VersionSummary[];
  versionDetails: Record<number, VersionDetail>;
  filters: FilterRow[];
  services: ServiceDetail[];
  lists: Record<ListName, ListRow[]>;
  overrides: OverrideRow[];
  coverage: CoverageView;
  geoip: GeoipView;
  requests: (CatalogRequestRow & {reads: number; sha: string})[];
  /** When set, the next requests end `failed` with this error code. */
  requestError: string | null;
  freshRequired: boolean;
  fresh: boolean;
  /** The writes the mock took, in order, as `"METHOD /path"`. */
  writes: string[];
  /** The bodies of those writes, in order. */
  bodies: unknown[];
};

const fail = (status: number, code: string, fields?: {name: string; code: string}[]): MockReply => ({status, body: errorBody(code, fields ? {fields} : {})});
const ok = (body: unknown, status = 200): MockReply => ({status, body});
/** The segment of the path at `index` with a `:verb` suffix cut off. */
const idOf = (call: MockCall, index = 3): string => decodeURIComponent(call.path.split("/")[index]!.split(":")[0]!);

let made = 0;
const newId = () => `00000000-0000-4000-8000-${String(950_000 + ++made).padStart(12, "0")}`;

/** Domains the denylist refuses, in the mock's world. */
const DENYLIST = new Set(["cdn.example.net", "edge.example.org"]);
const DOMAIN_LIMIT = 14;
const NAME_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]{2,}$/;

export function catalogMockState(over: Partial<CatalogMockState> = {}): CatalogMockState {
  const revisions = revisionsFixture();
  const versions = [statusFixture().current!, statusFixture().previous!];
  return {
    status: statusFixture(),
    sources: sourcesFixture(),
    revisions,
    revisionDetails: revisionDetailsFixture(revisions),
    versions,
    versionDetails: Object.fromEntries(versions.map((v) => [v.version, versionDetailFixture(v)])),
    filters: filtersFixture(),
    services: servicesFixture(),
    lists: {protected: listFixture("protected"), "no-redirect": listFixture("no-redirect"), "infra-denylist": listFixture("infra-denylist")},
    overrides: overridesFixture(),
    coverage: coverageFixture(),
    geoip: geoipFixture(),
    requests: [],
    requestError: null,
    freshRequired: false,
    fresh: false,
    writes: [],
    bodies: [],
    ...over,
  };
}

const rowOf = (s: ServiceDetail): ServiceRow => ({
  slug: s.slug,
  category_id: s.category_id,
  name_en: s.name_en,
  name_fa: s.name_fa,
  logo: s.logo,
  state: s.state,
  iranian: s.iranian,
  origin: s.origin,
  flags: s.flags,
  domain_count: s.domains.length,
});

const isIr = (pattern: string) => pattern.endsWith(".ir") || pattern.endsWith(".xn--mgba3a4f16a");

export function createCatalogMock(initial: Partial<CatalogMockState> = {}): {state: CatalogMockState; handlers: Record<MockKey, MockHandler>} {
  const state = catalogMockState(initial);

  const write =
    (key: string, run: (call: MockCall) => MockReply): MockHandler =>
    (call) => {
      if (state.freshRequired && !state.fresh) return fail(403, "totp_fresh_required");
      const reply = run(call);
      if ((reply.status ?? 200) < 400) {
        state.writes.push(key);
        state.bodies.push(call.body);
      }
      return reply;
    };

  const settled = (r: CatalogRequestRow) => r.state === "done" || r.state === "failed";
  /** A request of this kind and these params that still waits or runs is the one `request_running` names. */
  const open = (kind: string, params: unknown) => {
    const sha = JSON.stringify(params ?? {});
    return state.requests.find((r) => r.kind === kind && r.sha === sha && !settled(r));
  };
  const enqueue = (kind: string, params: unknown): MockReply => {
    if (open(kind, params)) return fail(409, "request_running");
    const row = {id: newId(), kind: kind as CatalogRequestRow["kind"], state: "queued" as const, error: null, reads: 0, sha: JSON.stringify(params ?? {})};
    state.requests.push(row);
    return ok({request_id: row.id}, 202);
  };
  // A build the test seeded as running (a status given with building: true) stays running: the worker is not modelled, and the status must not
  // be rewritten to false by the first read because no request of this mock is open.
  const seededBuilding = state.status.building;
  const refreshStatus = () => {
    state.status.building = seededBuilding || state.requests.some((r) => !settled(r));
    state.status.held_count = state.sources.filter((s) => s.held_revision_id).length;
  };

  const service = (slug: string) => state.services.find((s) => s.slug === slug);
  const owner = (pattern: string, except?: string) => state.services.find((s) => s.slug !== except && s.domains.some((d) => d.pattern === pattern));
  const addOverride = (target: OverrideRow["target"], key: string, op: OverrideRow["op"], note = "") => {
    state.overrides.unshift({id: newId(), target, key, op, note, created_at: new Date().toISOString()});
  };

  /** The checks of `domain_refused` and `iranian_name` that one service domain meets (15.1). */
  const domainRefusal = (s: Pick<ServiceDetail, "slug" | "iranian" | "domains">, pattern: string): MockReply | null => {
    if (!NAME_RE.test(pattern)) return fail(422, "domain_refused", [{name: "pattern", code: "public_suffix"}]);
    if (DENYLIST.has(pattern)) return fail(422, "domain_refused", [{name: "pattern", code: "denylist"}]);
    if (owner(pattern, s.slug)) return fail(422, "domain_refused", [{name: "pattern", code: "other_service"}]);
    if (s.domains.length >= DOMAIN_LIMIT) return fail(422, "domain_refused", [{name: "pattern", code: "limit"}]);
    if (isIr(pattern) && !s.iranian) return fail(422, "iranian_name");
    return null;
  };

  const listPage = (rows: ListRow[], call: MockCall) => {
    const q = (call.query.get("q") ?? "").toLowerCase();
    const origin = call.query.get("origin");
    const filtered = rows.filter((r) => (!q || r.pattern.includes(q)) && (!origin || r.origin === origin));
    return ok({items: filtered});
  };

  const editList = (name: ListName, body: ListEdit): MockReply => {
    const rows = state.lists[name];
    const labels = (p: string) => p.split(".").length;
    for (const a of body.add ?? []) {
      const p = a.pattern;
      if (!NAME_RE.test(p) || labels(p) < 2 || (name === "no-redirect" && labels(p) > 8)) return fail(422, "pattern_invalid");
      if (name === "no-redirect" && isIr(p)) return fail(422, "tld_rule");
      if (name === "no-redirect" && state.services.some((s) => !s.iranian && s.domains.some((d) => d.pattern === p || d.pattern.endsWith(`.${p}`)))) return fail(409, "covers_service");
      if (!a.note.trim()) return fail(400, "validation_failed", [{name: "note", code: "required"}]);
    }
    for (const r of body.remove ?? []) {
      if (!r.note.trim()) return fail(400, "validation_failed", [{name: "note", code: "required"}]);
      if (state.services.some((s) => s.iranian && s.domains.some((d) => d.pattern === r.pattern))) return fail(422, "iranian_name");
    }
    const target = ({protected: "protected", "no-redirect": "no_redirect", "infra-denylist": "infra_denylist"} as const)[name];
    for (const a of body.add ?? []) {
      if (!rows.some((r) => r.pattern === a.pattern)) rows.unshift({pattern: a.pattern, scope: name === "infra-denylist" ? null : (a.scope ?? "domain"), origin: "admin", flags: []});
      addOverride(target, a.pattern, "add", a.note);
    }
    for (const r of body.remove ?? []) {
      state.lists[name] = state.lists[name].filter((x) => x.pattern !== r.pattern);
      addOverride(target, r.pattern, "remove", r.note);
    }
    return ok({});
  };

  const handlers: Record<string, MockHandler> = {
    "POST /auth/totp/fresh": () => {
      state.fresh = true;
      return ok({fresh_until: "2099-01-01T00:00:00Z"});
    },

    // ---- status, sources, revisions -------------------------------------------------------------------------------------------------
    "GET /catalog/status": () => {
      refreshStatus();
      return ok(state.status);
    },
    "GET /catalog/sources": () => ok({items: state.sources}),
    "PATCH /catalog/sources/{id}": write("PATCH /catalog/sources/{id}", (call) => {
      const id = decodeURIComponent(call.path.slice("/catalog/sources/".length));
      const row = state.sources.find((s) => s.id === id);
      if (!row) return fail(404, "not_found");
      const enabled = (call.body as {enabled: boolean}).enabled;
      if (!enabled && row.required) return fail(409, "source_required");
      row.enabled = enabled;
      row.state = enabled ? (row.held_revision_id ? "held" : "ok") : "off";
      return ok(row);
    }),
    "GET /catalog/sources/{id}/revisions": (call) => {
      const id = decodeURIComponent(call.path.split("/")[3]!);
      if (!state.sources.some((s) => s.id === id)) return fail(404, "not_found");
      return ok({items: state.revisions.filter((r) => r.source_id === id)});
    },
    "GET /catalog/revisions/{id}": (call) => {
      const detail = state.revisionDetails[idOf(call)];
      return detail ? ok(detail) : fail(404, "not_found");
    },
    "POST /catalog/revisions/{id}:accept": write("POST /catalog/revisions/{id}:accept", (call) => decide(call, "held", "accepted")),
    "POST /catalog/revisions/{id}:reject": write("POST /catalog/revisions/{id}:reject", (call) => decide(call, "held", "rejected")),
    "POST /catalog/revisions/{id}:reopen": write("POST /catalog/revisions/{id}:reopen", (call) => decide(call, "rejected", "reopen")),

    // ---- versions --------------------------------------------------------------------------------------------------------------------
    "GET /catalog/versions": () => ok({items: state.versions}),
    "GET /catalog/versions/{v}": (call) => {
      const detail = state.versionDetails[Number(idOf(call))];
      return detail ? ok(detail) : fail(404, "not_found");
    },
    "POST /catalog/versions:rebuild": write("POST /catalog/versions:rebuild", (call) => {
      const body = (call.body ?? {}) as {accept_imports?: {slug: string; rows_sha256: string}[]};
      if ((body.accept_imports?.length ?? 0) > 100) return fail(400, "validation_failed");
      const kept = state.versionDetails[state.status.current?.version ?? 0]?.report.kept_services ?? [];
      for (const a of body.accept_imports ?? []) {
        // The digest names the rows the admin saw: a build that made other rows keeps the old ones and lists the service again (8.2 item 5).
        if (!kept.some((k) => k.slug === a.slug && k.rows_sha256 === a.rows_sha256 && k.reason !== "limit")) return fail(409, "revision_state");
      }
      const reply = enqueue("rebuild", body);
      if (reply.status === 202 && body.accept_imports?.length) {
        const taken = new Set(body.accept_imports.map((a) => a.slug));
        const report = state.versionDetails[state.status.current!.version]!.report;
        report.kept_services = report.kept_services.filter((k) => !taken.has(k.slug));
      }
      refreshStatus();
      return reply;
    }),
    "POST /catalog/versions:restore": write("POST /catalog/versions:restore", (call) => {
      const body = (call.body ?? {}) as {source?: string; replaces?: string};
      let params: unknown = body;
      if (body.source) {
        // A person-only source is one of restore_sources; any other has a revision to go back to when the pair would return it.
        const row = state.status.restore_sources.find((r) => r.source === body.source);
        if (!row && !state.status.pair_sources.includes(body.source)) return fail(409, "nothing_to_restore");
        if (row && body.replaces !== row.replaces) return fail(409, "revision_state");
      } else {
        if (!state.status.previous || state.status.pair_sources.length === 0) return fail(409, "nothing_to_restore");
        params = {};
      }
      const reply = enqueue("restore", params);
      refreshStatus();
      return reply;
    }),
    "GET /catalog/requests/{id}": (call) => {
      const row = state.requests.find((r) => r.id === idOf(call));
      if (!row) return fail(404, "not_found");
      row.reads += 1;
      if (row.reads === 1) row.state = "running";
      else if (!settled(row)) {
        row.state = state.requestError ? "failed" : "done";
        row.error = state.requestError ?? null;
      }
      refreshStatus();
      return ok({id: row.id, kind: row.kind, state: row.state, error: row.error ?? null});
    },

    // ---- filters ---------------------------------------------------------------------------------------------------------------------
    "GET /catalog/filters": () => ok({items: state.filters}),

    // ---- services --------------------------------------------------------------------------------------------------------------------
    "GET /catalog/services": (call) => {
      const q = (call.query.get("q") ?? "").toLowerCase();
      const category = call.query.get("category");
      const st = call.query.get("state");
      const flag = call.query.get("flag");
      const rows = state.services.filter(
        (s) =>
          (!q || s.slug.includes(q) || s.name_en.toLowerCase().includes(q) || s.name_fa.includes(q)) &&
          (!category || s.category_id === category) &&
          (!st || s.state === st) &&
          (!flag || s.flags.includes(flag as never)),
      );
      return ok({items: rows.map(rowOf), categories: CATEGORY_FIXTURES});
    },
    "GET /catalog/services/{slug}": (call) => {
      const s = service(idOf(call));
      return s ? ok(s) : fail(404, "not_found");
    },
    "POST /catalog/services": write("POST /catalog/services", (call) => {
      const body = call.body as ServiceCreate;
      if (service(body.slug)) return fail(409, "slug_taken");
      if (body.logo && !(LOGO_SLUGS as readonly string[]).includes(body.logo)) return fail(422, "logo_unknown");
      const draft = {slug: body.slug, iranian: body.iranian, domains: [] as ServiceDomain[]};
      for (const d of body.domains) {
        const refusal = domainRefusal(draft, d.pattern);
        if (refusal) return refusal;
        draft.domains.push(domainFixture(d.pattern, {kind: d.kind, origin: "admin", check: "unknown", checked_at: null}));
      }
      const created: ServiceDetail = {
        slug: body.slug,
        wire_id: 1_000_000 + state.services.length,
        category_id: body.category,
        name_en: body.name_en,
        name_fa: body.name_fa,
        name_fa_reviewed: true,
        logo: body.logo ?? null,
        state: "available",
        iranian: body.iranian,
        origin: "admin",
        flags: draft.domains.length === 1 ? ["one_domain"] : [],
        risk: body.risk,
        allowed_regions: body.allowed_regions && body.allowed_regions.length > 0 ? body.allowed_regions : null,
        single_reviewed: false,
        domains: draft.domains,
      };
      state.services.push(created);
      addOverride("service", body.slug, "add");
      return ok(created, 201);
    }),
    "PATCH /catalog/services/{slug}": write("PATCH /catalog/services/{slug}", (call) => {
      const s = service(idOf(call));
      if (!s) return fail(404, "not_found");
      const body = call.body as ServicePatch;
      if (body.logo && !(LOGO_SLUGS as readonly string[]).includes(body.logo)) return fail(422, "logo_unknown");
      // A service that turns Iranian takes its domains onto the never-proxied list (9.1 item 1); one that stops being Iranian may not hold a name of the list.
      if (body.iranian === false && s.domains.some((d) => isIr(d.pattern))) return fail(422, "iranian_name");
      if (body.category !== undefined) s.category_id = body.category;
      if (body.name_en !== undefined) s.name_en = body.name_en;
      if (body.name_fa !== undefined) {
        s.name_fa = body.name_fa;
        s.name_fa_reviewed = true;
        s.flags = s.flags.filter((f) => f !== "name_unreviewed");
      }
      if (body.name_fa_reviewed !== undefined) {
        s.name_fa_reviewed = body.name_fa_reviewed;
        if (body.name_fa_reviewed) s.flags = s.flags.filter((f) => f !== "name_unreviewed");
      }
      if (body.iranian !== undefined) s.iranian = body.iranian;
      if (body.risk !== undefined) s.risk = body.risk;
      // An empty list clears the regions (the route takes no null, 15.1) and the answer then carries `null`, as the route writes a list with nothing in it.
      if (body.allowed_regions !== undefined) s.allowed_regions = body.allowed_regions.length > 0 ? body.allowed_regions : null;
      if (body.logo !== undefined) s.logo = body.logo;
      if (body.state !== undefined) s.state = body.state;
      return ok(s);
    }),
    "POST /catalog/services/{slug}/domains": write("POST /catalog/services/{slug}/domains", (call) => {
      const s = service(call.path.split("/")[3]!);
      if (!s) return fail(404, "not_found");
      const body = call.body as DomainEdit;
      for (const r of body.remove ?? []) {
        // The domain of an Iranian service sits on the never-proxied list, and a person does not take it off from here (9.1 item 6).
        if (s.iranian && isIr(r)) return fail(422, "iranian_name");
      }
      for (const a of body.add ?? []) {
        const refusal = domainRefusal(s, a.pattern);
        if (refusal) return refusal;
        s.domains.push(domainFixture(a.pattern, {kind: a.kind, origin: "admin", check: "unknown", checked_at: null}));
        addOverride("service_domain", `${s.slug} ${a.pattern}`, "add");
      }
      for (const r of body.remove ?? []) {
        s.domains = s.domains.filter((d) => d.pattern !== r);
        addOverride("service_domain", `${s.slug} ${r}`, "remove");
      }
      s.flags = s.flags.filter((f) => f !== "one_domain");
      if (s.domains.length === 1) s.flags.push("one_domain");
      return ok(s);
    }),
    "POST /catalog/services:check": write("POST /catalog/services:check", () => enqueue("check_domains", {})),

    // ---- lists and overrides ---------------------------------------------------------------------------------------------------------
    "GET /catalog/lists/{list}": (call) => {
      const name = idOf(call) as ListName;
      return (LIST_NAMES as readonly string[]).includes(name) ? listPage(state.lists[name], call) : fail(404, "not_found");
    },
    "POST /catalog/lists/{list}": write("POST /catalog/lists/{list}", (call) => {
      const name = idOf(call) as ListName;
      if (!(LIST_NAMES as readonly string[]).includes(name)) return fail(404, "not_found");
      return editList(name, call.body as ListEdit);
    }),
    "GET /catalog/overrides": () => ok({items: state.overrides}),
    "DELETE /catalog/overrides/{id}": write("DELETE /catalog/overrides/{id}", (call) => {
      const row = state.overrides.find((o) => o.id === idOf(call));
      if (!row) return fail(404, "not_found");
      if (row.target === "service" && row.op === "add") return fail(409, "service_permanent");
      state.overrides = state.overrides.filter((o) => o.id !== row.id);
      return {status: 204};
    }),

    // ---- coverage and geoip ----------------------------------------------------------------------------------------------------------
    "GET /catalog/coverage": () => ok(state.coverage),
    "GET /catalog/geoip": () => ok(state.geoip),
    "GET /catalog/geoip/lookup": (call) => {
      const addr = call.query.get("addr") ?? "";
      const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(addr);
      const v6 = /^[0-9a-f:]+$/i.test(addr) && addr.includes(":");
      if (!(v4 && v4.slice(1).every((p) => Number(p) <= 255)) && !v6) return fail(400, "validation_failed", [{name: "addr", code: "invalid"}]);
      // 203.0.113.0/24 is a documentation range: the mock gives it a city, any other address a country alone.
      if (addr.startsWith("203.0.113.")) return ok({addr, country: "IR", city: "Tehran", asn: 64496, network: "Example Network"});
      return ok({addr, country: "DE", city: null, asn: null, network: null});
    },
  };

  function decide(call: MockCall, from: "held" | "rejected", to: "accepted" | "rejected" | "reopen"): MockReply {
    const id = idOf(call);
    const rev = state.revisions.find((r) => r.id === id);
    if (!rev) return fail(404, "not_found");
    if (rev.state !== from) return fail(409, "revision_state");
    const source = state.sources.find((s) => s.id === rev.source_id)!;
    if (to === "reopen") {
      // A reopen deletes the row and clears the etag: the content comes through every check again (6.3).
      state.revisions = state.revisions.filter((r) => r.id !== id);
      delete state.revisionDetails[id];
      source.rejected_count = Math.max(0, source.rejected_count - 1);
    } else {
      rev.state = to;
      rev.decided_at = new Date().toISOString();
      rev.decided_by_person = true;
      if (to === "accepted") {
        const old = state.revisions.find((r) => r.source_id === rev.source_id && r.state === "accepted" && r.id !== id);
        if (old) old.state = "previous";
        source.accepted_entries = rev.counts.entries;
      } else source.rejected_count += 1;
      source.held_revision_id = null;
      source.state = source.enabled ? "ok" : "off";
    }
    return enqueue(to === "accepted" ? "accept" : to === "rejected" ? "reject" : "reopen", {id});
  }

  return {state, handlers: handlers as Record<MockKey, MockHandler>};
}

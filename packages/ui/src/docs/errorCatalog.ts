// The error table of /docs/api (p7 11.5): the codes a holder of an API token can meet, with the HTTP status each one comes with. The statuses are the
// table of AUTH 14.3 as the code answers them (`profile_locked` is 423 in internal/api/routes_profiles.go, the rest as `httpx` raises them), and the words of each
// code are `api.errorTable.codes.<code>` in both languages. `errorCatalog.test.ts` holds this list to ERROR_CODES of the api client and to the `Errors:` lines
// of the public document, so a code the document starts to name fails there until it has a row and a text here.

export type ErrorRow = {code: string; status: number};

/** In the order a reader meets them: the request, the token, the thing, the state, the size, the values, the lock, the limits, the server. */
export const ROUTE_ERRORS: readonly ErrorRow[] = [
  {status: 400, code: "bad_request"},
  {status: 401, code: "token_invalid"},
  {status: 401, code: "invalid_credentials"},
  {status: 403, code: "token_read_only"},
  {status: 403, code: "token_ip_not_allowed"},
  {status: 403, code: "token_not_allowed"},
  {status: 403, code: "account_suspended"},
  {status: 404, code: "not_found"},
  {status: 409, code: "conflict"},
  {status: 409, code: "idempotency_key_reused"},
  {status: 409, code: "destinations_lost"},
  {status: 409, code: "endpoint_held"},
  {status: 409, code: "profile_in_use"},
  {status: 409, code: "job_running"},
  {status: 409, code: "unblock_state"},
  {status: 409, code: "asset_limit"},
  {status: 409, code: "not_ready"},
  {status: 409, code: "setup_unavailable"},
  {status: 413, code: "too_large"},
  {status: 422, code: "validation_failed"},
  {status: 422, code: "asset_invalid"},
  {status: 422, code: "range_outside_retention"},
  {status: 423, code: "profile_locked"},
  {status: 429, code: "rate_limited"},
  {status: 429, code: "too_many_attempts"},
  {status: 500, code: "internal"},
  {status: 503, code: "service_unavailable"},
  {status: 503, code: "server_busy"},
  {status: 503, code: "analytics_unavailable"},
  {status: 503, code: "analytics_too_heavy"},
];

/** The codes `validation_failed` puts in `fields` that apply to most operations; each operation's own text names the others it can answer. */
export const COMMON_FIELD_CODES = ["required", "invalid", "too_long", "exceeded", "duplicate", "exists", "out_of_range"] as const;

/** The words that stand in an error text for a literal of the protocol, so the Persian message holds no Latin text and the literal is drawn as technical. */
export const LITERALS = {
  keys: "code, request_id",
  body: "Error",
  retry: "retry_after_s",
  header: "Retry-After",
  fields: "fields",
  validation: "validation_failed",
} as const;

/**
 * The codes that an `Errors:` line of a description names. A line reads `Errors: \`a\`, \`b\` (\`max_x\` exceeded, \`c\`), \`d\`.` and ends at the end of its
 * paragraph; a backticked word in it is a route code, a field code or the name of a limit, and the caller tells them apart by the lists it holds.
 */
export function namedCodes(description: string | undefined): string[] {
  if (!description) return [];
  const out: string[] = [];
  for (const paragraph of description.split(/\n{2,}/)) {
    const at = paragraph.indexOf("Errors:");
    if (at < 0) continue;
    for (const match of paragraph.slice(at).matchAll(/`([a-z][a-z0-9_]*)`/g)) out.push(match[1]!);
  }
  return out;
}

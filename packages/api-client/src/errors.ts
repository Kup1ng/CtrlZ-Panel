// Spec 14.3. The error body of the API and the one class that carries it.

/**
 * Every code of AUTH 14.3 (both documents), plus `unknown` for a body that is not
 * `Error` JSON or carries a code this client does not know. OpenAPI types
 * `Error.code` as a plain string (open question 9), so `errors.test.ts` compares
 * this list with the Go constants of `internal/httpx` and with the `Errors:` lines
 * of both documents: a code added on the server fails that test until it is added
 * here and in `messages/*\/errors.json`.
 */
export const ERROR_CODES = [
  "bad_request",
  "session_expired",
  "invalid_credentials",
  "otp_invalid",
  "otp_expired",
  "totp_invalid",
  "totp_step_reused",
  "ticket_invalid",
  "passkey_invalid",
  "csrf_rejected",
  "password_change_required",
  "reauth_required",
  "account_suspended",
  "registration_closed",
  "setup_required",
  "totp_fresh_required",
  "step_up_required",
  "not_found",
  "invite_invalid",
  "passkey_unavailable",
  "conflict",
  "phone_unavailable",
  "totp_already_enabled",
  "totp_not_enabled",
  "totp_not_pending",
  "enforce_precondition_failed",
  "password_not_one_time",
  "too_large",
  "validation_failed",
  "invalid_phone",
  "password_weak",
  "rate_limited",
  "too_many_attempts",
  "otp_limited",
  "otp_locked",
  "internal",
  "service_unavailable",
  "server_busy",
  "sms_unavailable",
  "profile_locked",
  "profile_in_use",
  "idempotency_key_reused",
  "job_running",
  "endpoint_held",
  "destinations_lost",
  "token_not_allowed",
  "token_invalid",
  "token_ip_not_allowed",
  "token_read_only",
  "ip_unavailable",
  "ip_suspended",
  "needs_admin_approval",
  "setup_unavailable",
  // P5 7.1 and 7.4: a retention that goes down without the tick, and a Delete Account on an account an administrator holds.
  "confirm_required",
  "account_held",
  // P4 nodes (p4-nodes 9.4): the admin routes of the nodes, the pairs, the settings and the certificates. P4_ERROR_CODES names them.
  "fingerprint_mismatch",
  "enrollment_state",
  "key_reused",
  "node_limit_reached",
  "address_refused",
  "table_invalid",
  "node_state",
  "node_paired",
  "node_in_table",
  "second_peer",
  "global_pair_required",
  "pair_in_use",
  "upstream_loop",
  // p4b-proxy 13.1: a change of the global pair that takes a location away without naming it.
  "locations_lost",
  "qps_out_of_range",
  "domain_invalid",
  "transition_active",
  "cert_invalid",
  "cert_key_mismatch",
  "cert_not_public",
  "cert_expiring",
  // D82: the third address of a node (SC 5.2b) and the claim link (P3 7.5).
  "address_reused",
  "address_claimed",
  "node_outdated",
  "nodes_outdated",
  "legacy_dns_off",
  "endpoint_disabled",
  // P4b 13.2: the logo of a block page, its root certificate and the unblock requests.
  "asset_invalid",
  "asset_limit",
  "not_ready",
  "unblock_state",
  // P5 analytics routes (p5-analytics 6.2, 6.3, 8.2, 8.3).
  "analytics_unavailable",
  "analytics_too_heavy",
  "range_outside_retention",
  "realtime_limit",
  // P5 9.1: the filter mode preview has no log to read (no Endpoint of the profile is at the Full level).
  "preview_unavailable",
  "forbidden",
  // P4b Xray configs and locations (p4b-proxy 13.1).
  "xray_too_large",
  "xray_rejected",
  "xray_unknown_keys",
  "xray_left_out",
  "xray_config_limit",
  "tag_taken",
  "location_invalid",
  // P4b resolver document (p4b-proxy 8.1, 8.3).
  "resolver_invalid",
  "via_location_unavailable",
  "via_location_kind",
  // P5 Domain Test (p5-analytics 8.2): two tests of the account are still running.
  "test_running",
  // P6 operations (p6-ops 10.1): updates, bundles, the page upload, ACME and certificates. See P6_OPS_ERROR_CODES.
  "class_fixed",
  "class_offline_only",
  "bundle_state",
  "kind_refused",
  "below_min_version",
  "rollback_open",
  "upload_open",
  "upload_too_large",
  "no_space",
  "chunk_order",
  "chunk_size",
  "upload_hash",
  "acme_eab_needed",
  "caa_ca",
  "caa_not_seen",
  "terms_changed",
  "acme_not_ready",
  "order_open",
  "domain_not_set",
  "zone_not_live",
  "test_wildcard_only",
  "auto_off",
  "revoke_uploaded",
  "revoke_open",
  // An uploaded row that cannot be the one served (p6-ops 5.11).
  "cert_not_servable",
  // The install command with no node bundle above the floor (p6-ops 6.2 item 10), from POST /node-enrollments.
  "no_node_bundle",
  // P6 catalogue (p6-catalog 15.1, 15.3). See P6_CATALOG_ERROR_CODES.
  "source_required",
  "revision_state",
  "request_running",
  "nothing_to_restore",
  "slug_taken",
  "service_permanent",
  "domain_refused",
  "iranian_name",
  "logo_unknown",
  "pattern_invalid",
  "covers_service",
  "tld_rule",
  // p6-catalog 11.3, 15.3: a pair route that names a node whose dns holds no catalogue set while a version is current. The pair routes are P4's, the code is in P4_ERROR_CODES.
  "node_catalog_missing",
  // P7 admin completion (p7-admin-ops 4). All are 409 and name the state or the bound that stopped the action.
  "tenant_state",
  "phone_unsettled",
  "reset_too_soon",
  "reset_daily_limit",
  "delete_daily_limit",
  "nothing_to_reset",
  "use_reissue",
  "use_forgot_password",
  "claim_state",
  "plan_in_use",
  "plan_default",
  "plan_limit",
  "announcement_limit",
  "announcement_started",
  // CLAIMROUTE (p7-admin-ops 6.5): an admin range that no press of the Endpoint link in the last 24 hours proves.
  "ip_not_proven",
  // p7-admin-ops 5.12: a change of number for a user who still holds a password an administrator issued.
  "password_not_replaced",
  "user_sign_in_needed",
  // Client-only codes, never sent by the API (see CLIENT_ONLY_CODES).
  "unknown",
  "logout_all_incomplete",
] as const;

/**
 * The codes of p4-nodes 9.4. They are in ERROR_CODES above; the list is separate so that the test against internal/httpx can tell a
 * code that the branch of the routes has not yet brought to this tree from a code that is missing here.
 */
export const P4_ERROR_CODES = ["fingerprint_mismatch","enrollment_state","key_reused","node_limit_reached","address_refused","table_invalid","node_state","node_paired","node_in_table","second_peer","global_pair_required","pair_in_use","upstream_loop","locations_lost","qps_out_of_range","domain_invalid","transition_active","cert_invalid","cert_key_mismatch","cert_not_public","cert_expiring","address_reused","address_claimed","node_outdated","nodes_outdated","node_catalog_missing","forbidden"] as const;

/**
 * The codes of p6-ops 10.1, written here with their texts before O13 brings the routes (and their `internal/httpx` constants) to this tree, as
 * the P4 codes were: the test against internal/httpx allows one of these that Go does not have yet, and holds the ones it has to the list.
 */
export const P6_OPS_ERROR_CODES = ["class_fixed","class_offline_only","bundle_state","kind_refused","below_min_version","rollback_open","upload_open","upload_too_large","no_space","chunk_order","chunk_size","upload_hash","acme_eab_needed","caa_ca","caa_not_seen","terms_changed","acme_not_ready","order_open","domain_not_set","zone_not_live","test_wildcard_only","auto_off","revoke_uploaded","revoke_open","cert_not_servable","no_node_bundle"] as const;

/**
 * The codes of p6-catalog 15.3 that the admin catalogue routes answer, written here with their texts before A1 brings the routes (and their
 * `internal/httpx` constants) to this tree, as the P6 operations codes were. `iranian_name` and `pattern_invalid` are also field codes of
 * `FIELD_ERROR_CODES` (P2 answers them on a field); 15.1 lists them as route errors, so both readings are kept. `node_catalog_missing` of
 * 15.3 belongs to the pair routes of P4 and is not an admin catalogue answer.
 */
export const P6_CATALOG_ERROR_CODES = ["source_required","revision_state","request_running","nothing_to_restore","slug_taken","service_permanent","domain_refused","iranian_name","logo_unknown","pattern_invalid","covers_service","tld_rule"] as const;

/**
 * Codes the client makes up. `unknown` stands for any answer it cannot read.
 * `logout_all_incomplete`: Log out all met a dead session, the refresh that followed was refused, and
 * the browser's cookies are cleared, but the account's other sessions were NOT ended. Saying "session
 * ended" there would hide that; the text asks the user to sign in and repeat it. The tests that compare
 * ERROR_CODES with the server's list leave these out.
 */
export const CLIENT_ONLY_CODES = ["unknown", "logout_all_incomplete"] as const;

export type ErrorCode = (typeof ERROR_CODES)[number];

/** Codes of a field error, `Error.fields[].code` (AUTH 4.3 and the phone change routes). */
export const FIELD_ERROR_CODES = [
  "too_short",
  "too_common",
  "contains_phone",
  "repeated",
  "sequence",
  "weak",
  "required",
  "invalid",
  "expired",
  "locked",
  // P2 3.7 and P3 3.8: the one closed set of a field, the codes of a document (6.2) and of a limit (`exceeded`).
  "exceeded",
  "iranian_name",
  "duplicate",
  "exists",
  "out_of_range",
  "too_long",
  "not_available",
  "in_past",
  "unknown",
  "needs_folder_action",
  "has_inheriting_rules",
  "location_not_allowed",
  "no_shared_destination",
  "json_syntax",
  "format_unknown",
  "version_unsupported",
  "unknown_member",
  "type",
  "same_profile",
  "needs_authorized_ip",
  "grid",
  "overlap",
  "reserved",
  "current_address",
  "last_authorized",
  "reserved_range",
  "unsupported_family",
  // P7 (p7-admin-ops 5.5): the phone typed to confirm a deletion is not the account's.
  "mismatch",
  // The closed `pattern_*` set of the rule parser (P2 3.7). A pattern code this list lacks reads as `pattern_invalid`.
  "pattern_empty",
  "pattern_invalid",
  "pattern_too_long",
  "pattern_empty_label",
  "pattern_label_too_long",
  "pattern_name_too_long",
  "pattern_star_count",
  "pattern_star_unicode",
  "pattern_punycode",
  "pattern_no_registrable",
  "pattern_negated_name",
  "pattern_ip_literal",
  "pattern_bad_byte",
  "pattern_bad_geo",
  "pattern_bad_cc",
  "pattern_bad_asn",
  "pattern_source_asn",
] as const;

export type FieldErrorCode = (typeof FIELD_ERROR_CODES)[number];

/**
 * Field codes of the P2 and P3 screens that the admin console also answers, with its own sentence (`admin.fieldErrors`). The shared
 * `errors.fields` holds no code that the admin namespace answers, or one app's sentence could stand for the other's (wp10-r5-2), so the
 * lines of these three are root keys of the `profiles` namespace, and the screens read them with `useFieldErrorText("profiles")`.
 */
export const SCREEN_OWN_FIELD_CODES = ["out_of_range", "not_available", "unknown"] as const;

export type FieldError = {name: string; code: string};

const KNOWN = new Set<string>(ERROR_CODES);

export function isErrorCode(value: unknown): value is ErrorCode {
  return typeof value === "string" && KNOWN.has(value);
}

/**
 * The message is the code alone: no URL, no body, nothing a console or an error
 * boundary could leak (spec 14.3). `requestId` is what the owner quotes.
 */
export class ApiError extends Error {
  override readonly name = "ApiError";
  constructor(
    readonly status: number,
    readonly code: ErrorCode,
    readonly requestId?: string,
    readonly retryAfterS?: number,
    readonly fields?: FieldError[],
    /** For `step_up_required` only: `METHOD /path` of the request that was refused, which the dialog makes a token for (AUTH 3.5a). */
    readonly target?: string,
  ) {
    super(code);
  }
}

export function isApiError(value: unknown): value is ApiError {
  // `name` as well as `instanceof`: two copies of this module (a test and the app) must still agree.
  return value instanceof ApiError || (value instanceof Error && value.name === "ApiError" && "code" in value);
}

/** True for an `ApiError` with one of `codes`. */
export function hasCode(error: unknown, ...codes: ErrorCode[]): error is ApiError {
  return isApiError(error) && codes.includes(error.code);
}

const MAX_RETRY_S = 86_400;

function cleanSeconds(value: unknown): number | undefined {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= MAX_RETRY_S ? value : undefined;
}

// Retry-After is delta-seconds on our routes. The HTTP-date form is ignored.
function headerSeconds(value: string | null): number | undefined {
  if (value === null || !/^\d{1,6}$/.test(value.trim())) return undefined;
  return cleanSeconds(Number(value));
}

/** The most that any answer names: Import and Upload say up to 100 problems of a file (spec p2 6.2), and the body is already bounded to 64 KiB. */
const MAX_FIELDS = 100;

function cleanFields(value: unknown): FieldError[] | undefined {
  if (!Array.isArray(value)) return undefined;
  const out: FieldError[] = [];
  for (const item of value.slice(0, MAX_FIELDS)) {
    if (typeof item !== "object" || item === null) continue;
    const {name, code} = item as Record<string, unknown>;
    if (typeof name === "string" && typeof code === "string" && name.length <= 64 && code.length <= 64) out.push({name, code});
  }
  return out.length > 0 ? out : undefined;
}

/**
 * Builds the `ApiError` of a non-2xx response. A body that is not `Error` JSON, or
 * names a code this client does not know, becomes `unknown`; the status survives.
 * `Retry-After` fills `retryAfterS` when the body lacks it.
 */
export async function apiErrorFromResponse(response: Response): Promise<ApiError> {
  let body: Record<string, unknown> | undefined;
  try {
    const text = await response.clone().text();
    if (text.length <= 65_536) {
      const parsed: unknown = JSON.parse(text);
      if (typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)) body = parsed as Record<string, unknown>;
    }
  } catch {
    body = undefined;
  }

  const code: ErrorCode = body && isErrorCode(body.code) ? body.code : "unknown";
  const rawId = body && typeof body.request_id === "string" ? body.request_id : response.headers.get("X-Request-Id");
  const requestId = rawId && rawId.length <= 64 && /^[\w.-]+$/.test(rawId) ? rawId : undefined;
  const retryAfterS = cleanSeconds(body?.retry_after_s) ?? headerSeconds(response.headers.get("Retry-After"));
  return new ApiError(response.status, code, requestId, retryAfterS, cleanFields(body?.fields));
}

/**
 * The `errors.<code>` message key for anything thrown by the client. A network
 * failure and any other throw are `unknown` as well: the text for it says "try again".
 */
export function errorMessageKey(error: unknown): ErrorCode {
  return isApiError(error) ? error.code : "unknown";
}

/**
 * The ICU values every `errors.*` message may use. A message with a countdown
 * has an `=0` branch for "no figure", so these are always safe to pass.
 */
export function errorMessageArgs(error: unknown): {retryAfterS: number} {
  return {retryAfterS: isApiError(error) ? (error.retryAfterS ?? 0) : 0};
}

/** Field name to field error code, for `Form validationErrors` (spec 10). */
export function fieldErrors(error: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (isApiError(error)) for (const f of error.fields ?? []) out[f.name] ??= f.code;
  return out;
}

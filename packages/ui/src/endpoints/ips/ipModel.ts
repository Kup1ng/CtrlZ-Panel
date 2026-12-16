import type {AuthorizedIP, IPClaim} from "@ctrlz/api-client/hooks/clients.ts";

// The IPs page (spec p3 10, 4, 5; T-262, T-263, T-267), without React so a plain test holds its rules.

export const MAX_CIDRS = 100;

const V4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
// Hex groups and colons, with at most one `::`, and an optional trailing dotted quad. The server decides what is a real address and what range
// is allowed (it knows /16 and /32 limits); this only keeps a sentence or a typo from costing a request.
function isV6(text: string): boolean {
  if (!/^[0-9a-f:.]+$/i.test(text) || !text.includes(":")) return false;
  if ((text.match(/::/g) ?? []).length > 1 || text.includes(":::")) return false;
  const tail = text.split(":").pop() ?? "";
  const dotted = tail.includes(".");
  if (dotted && !V4.test(tail)) return false;
  const groups = text.split(":").filter((g) => g !== "");
  const count = groups.length + (dotted ? 1 : 0);
  if (groups.some((g, i) => !(dotted && i === groups.length - 1) && !/^[0-9a-f]{1,4}$/i.test(g))) return false;
  return text.includes("::") ? count <= 7 : count === 8;
}

/** An address or a prefix as a person writes it: `203.0.113.7`, `198.51.100.0/24`, `2001:db8::/48`. */
export function looksLikeCidr(text: string): boolean {
  const [address = "", length, ...rest] = text.split("/");
  if (rest.length > 0 || address === "") return false;
  const v4 = V4.test(address);
  if (!v4 && !isV6(address)) return false;
  if (length === undefined) return true;
  if (!/^\d{1,3}$/.test(length)) return false;
  return Number(length) <= (v4 ? 32 : 128);
}

/** Digits of the Persian and Arabic-Indic sets are read as the Latin ones, since an address is typed on whichever keyboard is in use. */
export const latinDigits = (text: string): string =>
  text.replace(/[۰-۹]/g, (d) => String(d.charCodeAt(0) - 0x6f0)).replace(/[٠-٩]/g, (d) => String(d.charCodeAt(0) - 0x660));

export type ParsedCidrs = {items: string[]; bad: {index: number; text: string}[]; tooMany: boolean};

/** One address or prefix to a line, or separated by commas, spaces or semicolons: what a paste from a router's page looks like. Repeats are dropped. */
export function parseCidrs(text: string): ParsedCidrs {
  const seen = new Set<string>();
  const items: string[] = [];
  const bad: ParsedCidrs["bad"] = [];
  const pieces = latinDigits(text)
    .split(/[\s,;،؛]+/)
    .filter(Boolean);
  for (const piece of pieces) {
    if (seen.has(piece)) continue;
    seen.add(piece);
    if (!looksLikeCidr(piece)) bad.push({index: items.length, text: piece});
    items.push(piece);
  }
  return {items, bad, tooMany: items.length > MAX_CIDRS};
}

// The claim link (D82, spec p3 7.5): `https://<claim host>/c/<26 characters of base32>`. The URL comes from our API, so it is checked for its shape before
// it is put into a shell line that a person pastes into a router: a host that is a plain DNS name and a value of the grammar, nothing else.
const LINK_VALUE = /^[a-z2-7]{26}$/;
const DNS_NAME = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i;

export const isDnsName = (text: string): boolean => text.length <= 253 && DNS_NAME.test(text);

/** The host and the value of a claim link, or null when the URL has any other shape (a query, a port, a user, another path). */
export function claimLinkParts(url: string): {host: string; value: string} | null {
  let parsed: URL;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  if (parsed.protocol !== "https:" || parsed.port !== "" || parsed.username !== "" || parsed.password !== "" || parsed.search !== "" || parsed.hash !== "") return null;
  const value = parsed.pathname.startsWith("/c/") ? parsed.pathname.slice(3) : "";
  return isDnsName(parsed.hostname) && LINK_VALUE.test(value) ? {host: parsed.hostname, value} : null;
}

/**
 * The line a router's scheduler runs to press the link by itself (p3 7.5 Script line). `-4` because claims are IPv4. Null while the link has an odd
 * shape: a line with a value that was not checked is never offered.
 */
export function claimScriptLine(url: string): string | null {
  const parts = claimLinkParts(url);
  if (!parts) return null;
  return `curl -4 -fsS -H 'Content-Type: application/json' -d '{"link":"${parts.value}","confirm":true}' https://${parts.host}/api/v1/public/claim-link`;
}

/** An address registered by support (a range, `source` admin): it is shown marked, and no press moves it. */
export const setBySupport = (claim: Pick<IPClaim, "source">): boolean => claim.source === "admin";

/** Whether the auto-delete switch is drawn: the sweep releases an active address made by a link and never a range set by support (spec 4.6), so a switch there would promise what never happens. */
export const hasAutoDelete = (claim: Pick<IPClaim, "source" | "state">): boolean => claim.state === "active" && !setBySupport(claim);

/** Whether Plain DNS answers any network of the Endpoint: it is on and an active claim holds an address. Judged only once the list is read. */
export const hasActiveClaim = (claims: readonly Pick<IPClaim, "state">[]): boolean => claims.some((c) => c.state === "active");

/**
 * What protects an authorized address from a delete (T-263): it is the address of this browser, or it is the last one while Require is on.
 * `total` is how many the Endpoint holds; the screen knows it only from the pages it loaded, so while more pages may exist a row is not called
 * the last (the server refuses a delete of the last one all the same, with `last_authorized`).
 */
export type Protection = "current" | "last" | null;
export function protectionOf(row: Pick<AuthorizedIP, "is_current">, requireOn: boolean, loaded: number, complete: boolean): Protection {
  if (row.is_current) return "current";
  if (requireOn && complete && loaded <= 1) return "last";
  return null;
}

/** A selection of authorized rows that a delete would leave empty under Require. */
export const emptiesRequire = (requireOn: boolean, loaded: number, complete: boolean, selected: number): boolean => requireOn && complete && selected >= loaded;

// Plain DNS counts one identity per active claim while the Endpoint has it on (spec p3 3.3), and each identity has its own stack. A write that
// removes such a claim empties that identity's stack, so every locked profile in it is needed, not any one (S6-r3-5).
const holdsIdentity = (claim: Pick<IPClaim, "state">): boolean => claim.state === "active";

/** Whether releasing this claim takes away a Plain DNS identity of the Endpoint. */
export const releaseEmptiesStack = (legacyDns: boolean, claim: Pick<IPClaim, "state">): boolean => legacyDns && holdsIdentity(claim);

/**
 * Whether deleting a Dynamic DNS host takes the stack away: under Require it does, and with Plain DNS on it may release a claim an older host
 * made (a claim with `source` ddns, made before D82; no new one is made). The claims of one host are not told apart on the page, so any such
 * claim counts; while they are not read yet the answer is the cautious one.
 */
export function hostDeleteEmptiesStack(requireOn: boolean, legacyDns: boolean, claims: readonly Pick<IPClaim, "state" | "source">[] | undefined): boolean {
  if (requireOn) return true;
  if (!legacyDns) return false;
  return claims === undefined || claims.some((c) => c.source === "ddns" && holdsIdentity(c));
}

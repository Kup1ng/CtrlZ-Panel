// Where a domain name says whose it is. Anybody can register a name and put `www.khanacademy.org.` in front of it, so the part a person must read
// before they allow or trust a name is its END, and a list that cuts names must cut their start.
//
// This is a reading aid and not the public suffix list, which the panel does not carry: it picks what is drawn strongly and what a shortened
// name keeps at the very least. Nothing decides anything by it.

// Registries that sell one level down under a two-letter country code (co.ir, ac.uk): there the registered name is three labels.
const SECOND_LEVELS = new Set(["ac", "co", "com", "edu", "gov", "id", "net", "org", "sch"]);

/** `head` + `end` is the name. `end` is the registrable end; `head` is what stands in front of it, with its dot, or nothing. */
export function splitDomain(name: string): {head: string; end: string} {
  const bare = name.replace(/\.$/, "");
  const labels = bare.split(".");
  const count = labels.length >= 3 && labels.at(-1)!.length === 2 && SECOND_LEVELS.has(labels.at(-2)!.toLowerCase()) ? 3 : 2;
  const cut = bare.length - labels.slice(-count).join(".").length;
  return {head: name.slice(0, cut), end: name.slice(cut)};
}

/** A longer name is shortened in a row: about three lines of a 360px phone. */
export const NAME_LIMIT = 64;

/**
 * The end of a name too long to show whole in a row: whole labels from the right, up to `limit`, and never less than the registrable end. A cut
 * inside a label could leave `…khanacademy.org` of `evilkhanacademy.org`. Null when the name is to be shown whole.
 */
export function shortName(name: string, limit = NAME_LIMIT): string | null {
  if (name.length <= limit) return null;
  const {head, end} = splitDomain(name);
  if (head === "") return null;
  let shown = end;
  for (const label of head.slice(0, -1).split(".").reverse()) {
    if (label.length + 1 + shown.length > limit) break;
    shown = `${label}.${shown}`;
  }
  return shown;
}

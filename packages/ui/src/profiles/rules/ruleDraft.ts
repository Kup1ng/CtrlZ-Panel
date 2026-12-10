// Domains handed from one screen to the rule dialog of another: Choose Service finds no service for what was typed and offers it as a custom
// rule (PR-05), and the Statistics and Activity Log pages offer a name (or the distinct names of the rows a person selected) as new rules. The rule
// dialog is on the Rules tab, a different page, and its address carries only the dialog's name, so the domains wait here for one opening. They are
// kept for a minute at most, so a domain nobody opened does not appear in a rule dialog opened much later.

const KEEP_MS = 60_000;
let draft: {domains: string[]; at: number} | null = null;

export function setRuleDraftDomain(domain: string, now = Date.now()): void {
  draft = {domains: [domain], at: now};
}

/** Several names for one dialog (the Activity Log's Create rule). The dialog shows each as a tag, one rule each. */
export function setRuleDraftDomains(domains: readonly string[], now = Date.now()): void {
  draft = {domains: [...domains], at: now};
}

/** The waiting domain, without taking it: React may run a state initialiser twice, and the first run must not eat it. */
export function peekRuleDraftDomain(now = Date.now()): string | null {
  return peekRuleDraftDomains(now)[0] ?? null;
}

/** Every waiting domain, without taking them. */
export function peekRuleDraftDomains(now = Date.now()): string[] {
  return draft && now - draft.at <= KEEP_MS ? draft.domains : [];
}

export function clearRuleDraftDomain(): void {
  draft = null;
}

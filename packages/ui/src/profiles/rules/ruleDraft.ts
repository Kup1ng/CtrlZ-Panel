// A domain handed from one screen to the rule dialog of another: Choose Service finds no service for what was typed and offers it as a custom
// rule (PR-05). The rule dialog is on the Rules tab, a different page, and its address carries only the dialog's name, so the domain waits
// here for one opening. It is kept for a minute at most, so a domain nobody opened does not appear in a rule dialog opened much later.

const KEEP_MS = 60_000;
let draft: {domain: string; at: number} | null = null;

export function setRuleDraftDomain(domain: string, now = Date.now()): void {
  draft = {domain, at: now};
}

/** The waiting domain, without taking it: React may run a state initialiser twice, and the first run must not eat it. */
export function peekRuleDraftDomain(now = Date.now()): string | null {
  return draft && now - draft.at <= KEEP_MS ? draft.domain : null;
}

export function clearRuleDraftDomain(): void {
  draft = null;
}

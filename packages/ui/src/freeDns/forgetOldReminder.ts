import {onSessionEnd} from "@ctrlz/api-client/sessionEnd.ts";

// The add-address reminder of P4 (T-557) kept, per Endpoint, the public IPv4 address of a sign-in in localStorage and forgot it at the end of a session.
// D82 removed the reminder and its writer, but a browser that used it still holds those keys, and on a shared computer they would now outlive the
// sign-out that used to clear them (W-r1-6). Nothing writes them any more, so this only removes: once when the app loads, which cleans a browser that
// never signs out again, and at every end of a session as before.
const PREFIX = "ctrlz.freeDnsRemind.";

/** Removes every key the old reminder wrote. Storage that is refused or absent holds nothing of ours. */
export function forgetOldReminder(): void {
  try {
    const keys: string[] = [];
    for (let i = 0; i < window.localStorage.length; i++) {
      const key = window.localStorage.key(i);
      if (key?.startsWith(PREFIX)) keys.push(key);
    }
    for (const key of keys) window.localStorage.removeItem(key);
  } catch {
    // Nothing of ours can be in it.
  }
}

onSessionEnd(forgetOldReminder);
if (typeof window !== "undefined") forgetOldReminder();

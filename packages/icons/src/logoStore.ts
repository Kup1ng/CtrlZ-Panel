import type {LogoTables} from "./logoLookup.ts";

// The logo table is a chunk of its own: most pages draw no logo, and the ones that do can draw letters while it arrives. It is fetched from our
// own origin, once, by the first logo that mounts in a browser, and kept for every later one.
let tables: LogoTables | null = null;
let pending: Promise<void> | null = null;
const listeners = new Set<() => void>();

const importTables = (): Promise<LogoTables> => import("./logoTable.generated.ts");

/** Loads the table and tells the listeners. A failed load leaves the letters and lets the next mounted logo try again. */
export function loadLogos(load: () => Promise<LogoTables> = importTables): Promise<void> {
  pending ??= load().then(
    (loaded) => {
      tables = loaded;
      for (const listener of listeners) listener();
    },
    () => {
      pending = null;
    },
  );
  return pending;
}

export function subscribeLogos(listener: () => void): () => void {
  listeners.add(listener);
  if (!tables) void loadLogos();
  return () => {
    listeners.delete(listener);
  };
}

/** The table, or null until it has arrived. The same object every time, as useSyncExternalStore needs. */
export const logoTables = (): LogoTables | null => tables;

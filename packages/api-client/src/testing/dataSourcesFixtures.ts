import type {DataSources} from "../hooks/dataSources.ts";

// The answer of `GET /catalog/data-sources` (p6-catalog 15.2) for the panel's mock mode and its tests. The names, addresses and notices are
// examples; the real texts come from the registry in the binary.

const DAY = 86_400_000;

export function dataSourcesFixture(now = Date.now()): DataSources {
  const at = (days: number) => new Date(now - days * DAY).toISOString();
  return {
    sources: [
      {
        name: "DB-IP Lite",
        address_text: "download.db-ip.com/free/dbip-city-lite-2026-12.mmdb.gz",
        licence: "CC BY 4.0",
        notice: "IP geolocation by DB-IP.",
        version: "2026-12",
        updated_at: at(3),
      },
      {
        name: "Example blocklist",
        address_text: "lists.example.test/blocklist.txt",
        licence: "GPL-3.0",
        notice: "",
        version: "2026-12-08",
        updated_at: at(1),
      },
      {
        name: "Example service names",
        address_text: "data.example.test/services.json",
        licence: "MIT",
        notice: "Copyright the example authors.",
        version: "2026-11-30",
        updated_at: at(9),
      },
    ],
  };
}

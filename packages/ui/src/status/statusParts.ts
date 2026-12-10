// The pure part of the Status page (P5 8.9), kept out of the component so the rule has a test.

export type Level = "ok" | "degraded" | "down" | "unknown";

/**
 * The ingest state of `GET /analytics/status` as a level of the page. The route says `ok`, `delayed` or `unavailable`; a state this page does
 * not know, or none because the read has not answered, is "not reported" and never healthy: a green row that nobody measured is the one
 * mistake this page must not make.
 */
export function analyticsLevel(state: string | undefined): Level {
  switch (state) {
    case "ok":
      return "ok";
    case "delayed":
      return "degraded";
    case "unavailable":
      return "down";
    default:
      return "unknown";
  }
}

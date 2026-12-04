import {apiErrorFromResponse} from "./errors.ts";
import type {components} from "./generated/panel";

// Spec p5-analytics 8.3. The reader of Real-Time: `GET /analytics/logs/stream` as server-sent events.
//
// A browser's `EventSource` would do the transport, but it hides the status and the body of a refusal, and the page must tell a full quota
// (409 `realtime_limit`, with the number) from a stopped analytics store (503). So the stream is read with `fetch`, which gives the answer as
// the client's own `ApiError`, and the few lines of the event-stream format are parsed here. No request leaves the origin: the path is the
// panel's own, and the cookies go with it as they do for every call.

export type AnalyticsLogRow = components["schemas"]["AnalyticsLogRow"];

export type SseEvent = {event: string; data: string; id: string | undefined};

/**
 * A parser of the text/event-stream format: feed it the decoded chunks as they arrive and it calls `onEvent` for each whole event. A line
 * ends with LF, CR LF or CR; a blank line ends an event; a line that starts with a colon is a comment (the server's keep-alive ticks are
 * events, but a proxy may add comments); `data` lines join with a line feed. A chunk may end anywhere, even between the CR and the LF.
 */
export function createSseParser(onEvent: (event: SseEvent) => void): (chunk: string) => void {
  let pending = "";
  let event = "";
  let data: string[] = [];
  let id: string | undefined;
  let sawData = false;

  const line = (text: string) => {
    if (text === "") {
      if (sawData) onEvent({event: event === "" ? "message" : event, data: data.join("\n"), id});
      event = "";
      data = [];
      sawData = false;
      return;
    }
    if (text.startsWith(":")) return;
    const colon = text.indexOf(":");
    const field = colon === -1 ? text : text.slice(0, colon);
    let value = colon === -1 ? "" : text.slice(colon + 1);
    if (value.startsWith(" ")) value = value.slice(1);
    if (field === "event") event = value;
    else if (field === "data") {
      data.push(value);
      sawData = true;
    } else if (field === "id" && !value.includes("\0")) id = value;
  };

  return (chunk) => {
    pending += chunk;
    // A CR at the very end may be the first half of a CR LF: it waits for the next chunk.
    const hold = pending.endsWith("\r") ? 1 : 0;
    const ready = pending.slice(0, pending.length - hold);
    const parts = ready.split(/\r\n|\n|\r/);
    pending = parts.pop()! + pending.slice(pending.length - hold);
    for (const part of parts) line(part);
  };
}

export type StreamEndReason = "session" | "unavailable" | "lifetime";

const END_REASONS: readonly string[] = ["session", "unavailable", "lifetime"];

export type LogStreamParams = {
  endpoint_id?: readonly string[];
  client_id?: readonly string[];
  profile_id?: readonly string[];
  action?: readonly string[];
  protocol?: readonly string[];
  rcode?: readonly string[];
  qtype?: readonly number[];
  filter?: readonly number[];
  service?: readonly number[];
  location?: readonly number[];
  q?: string;
};

/** The query string of the stream: each list repeats its parameter, and an empty list or text is left out. */
export function streamQuery(params: LogStreamParams): string {
  const out = new URLSearchParams();
  for (const [name, value] of Object.entries(params)) {
    if (Array.isArray(value)) for (const item of value) out.append(name, String(item));
    else if (typeof value === "string" && value !== "") out.append(name, value);
  }
  return out.toString();
}

export type LogStreamHandlers = {
  /** New rows, oldest first as the server sent them, with the position after them (the `id:` of the event, to resume from). */
  onRows: (rows: AnalyticsLogRow[], id: string | undefined) => void;
  /**
   * The server is alive and has nothing new. `id` is the position the stream has reached (the `id:` of the event, to resume from): a stream
   * that matched nothing still moved, and a reopen from an older position would show rows that came in the meantime twice or skip them.
   */
  onTick: (id: string | undefined) => void;
};

const BASE = "/api/v1";

/**
 * Reads one stream until it ends. Resolves with the reason of the server's `end` event, or `"closed"` when the body ended with none
 * (a proxy cut it, or the caller aborted: the caller tells the two apart by its own signal). A refusal (409 `realtime_limit`, 503
 * `analytics_unavailable`, 429, an ended session) is thrown as the client's `ApiError`; so is a network failure, as the `TypeError` of `fetch`.
 */
export async function runLogStream(params: LogStreamParams, options: {lastEventId?: string; signal: AbortSignal}, handlers: LogStreamHandlers): Promise<StreamEndReason | "closed"> {
  const query = streamQuery(params);
  const response = await fetch(`${BASE}/analytics/logs/stream${query === "" ? "" : `?${query}`}`, {
    method: "GET",
    headers: {Accept: "text/event-stream", ...(options.lastEventId ? {"Last-Event-ID": options.lastEventId} : {})},
    credentials: "same-origin",
    cache: "no-store",
    signal: options.signal,
  });
  if (!response.ok) throw await apiErrorFromResponse(response);
  if (!response.body) return "closed";

  // A holder, not a plain variable: the parser sets it from inside its callback, which the compiler does not follow.
  const state: {ended: StreamEndReason | null} = {ended: null};
  const parse = createSseParser((event) => {
    if (event.event === "rows") {
      const body = safeJson(event.data);
      const rows = body && typeof body === "object" && Array.isArray((body as {rows?: unknown}).rows) ? ((body as {rows: AnalyticsLogRow[]}).rows) : [];
      handlers.onRows(rows, event.id);
    } else if (event.event === "tick") {
      handlers.onTick(event.id);
    } else if (event.event === "end") {
      const body = safeJson(event.data);
      const reason = body && typeof body === "object" ? (body as {reason?: unknown}).reason : undefined;
      state.ended = typeof reason === "string" && END_REASONS.includes(reason) ? (reason as StreamEndReason) : "unavailable";
    }
  });

  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) break;
      parse(decoder.decode(value, {stream: true}));
      if (state.ended) break;
    }
  } finally {
    // Stop reading and let the connection go, whichever way the loop ended.
    void reader.cancel().catch(() => undefined);
  }
  return state.ended ?? "closed";
}

function safeJson(text: string): unknown {
  try {
    return JSON.parse(text);
  } catch {
    return undefined;
  }
}

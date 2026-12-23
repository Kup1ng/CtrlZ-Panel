import {describe, expect, it, vi} from "vitest";

import {createSseParser, runLogStream, streamQuery, type SseEvent} from "./analyticsStream.ts";

const parse = (chunks: string[]): SseEvent[] => {
  const out: SseEvent[] = [];
  const feed = createSseParser((e) => out.push(e));
  for (const chunk of chunks) feed(chunk);
  return out;
};

describe("the event-stream parser", () => {
  it("reads events with their names, data and ids", () => {
    const events = parse(["event: rows\nid: 5.10\ndata: {\"rows\":[]}\n\n", "event: tick\ndata: {}\n\n"]);
    expect(events).toEqual([
      {event: "rows", data: '{"rows":[]}', id: "5.10"},
      {event: "tick", data: "{}", id: "5.10"},
    ]);
  });

  it("is not confused by a chunk that ends anywhere, even between CR and LF", () => {
    const text = "event: rows\r\nid: 1.2\r\ndata: {\"rows\":[]}\r\n\r\n";
    for (let cut = 1; cut < text.length; cut++) {
      expect(parse([text.slice(0, cut), text.slice(cut)])).toEqual([{event: "rows", data: '{"rows":[]}', id: "1.2"}]);
    }
  });

  it("joins data lines, ignores comments, and drops an event that has no data", () => {
    expect(parse([": keep-alive\n\nevent: x\ndata: a\ndata: b\n\n"])).toEqual([{event: "x", data: "a\nb", id: undefined}]);
  });
});

describe("the stream's query", () => {
  it("repeats each list and leaves out what is empty", () => {
    expect(streamQuery({endpoint_id: ["a", "b"], action: [], qtype: [1, 28], q: "", protocol: ["doh"]})).toBe("endpoint_id=a&endpoint_id=b&qtype=1&qtype=28&protocol=doh");
    expect(streamQuery({q: "shop"})).toBe("q=shop");
  });
});

function streamOf(parts: string[]): Response {
  const encoder = new TextEncoder();
  let i = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(controller) {
      if (i < parts.length) controller.enqueue(encoder.encode(parts[i++]));
      else controller.close();
    },
  });
  return new Response(body, {status: 200, headers: {"content-type": "text/event-stream"}});
}

describe("runLogStream", () => {
  it("delivers rows, ticks and the end reason, and resumes with Last-Event-ID", async () => {
    const fetchMock = vi.fn(async () => streamOf(['event: rows\nid: 1.5\ndata: {"rows":[{"row_id":"7"}]}\n\n', "id: 1.9\nevent: tick\ndata: {}\n\n", 'event: end\ndata: {"reason":"lifetime"}\n\n']));
    vi.stubGlobal("fetch", fetchMock);
    const rows: string[] = [];
    const ticks: (string | undefined)[] = [];
    const ended = await runLogStream({endpoint_id: ["e"]}, {lastEventId: "1.4", signal: new AbortController().signal}, {onRows: (r, id) => rows.push(`${r.length}@${id}`), onTick: (id) => void ticks.push(id)});
    expect(ended).toBe("lifetime");
    expect(rows).toEqual(["1@1.5"]);
    // The tick carries the position the stream reached (C12-r1-2): a reopen after a quiet stretch resumes from it.
    expect(ticks).toEqual(["1.9"]);
    const [url, init] = fetchMock.mock.calls[0] as unknown as [string, RequestInit];
    expect(url).toBe("/api/v1/analytics/logs/stream?endpoint_id=e");
    expect((init.headers as Record<string, string>)["Last-Event-ID"]).toBe("1.4");
    vi.unstubAllGlobals();
  });

  it("is closed when the body ends with no end event, and throws the client's error for a refusal", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => streamOf(["event: tick\ndata: {}\n\n"])));
    expect(await runLogStream({}, {signal: new AbortController().signal}, {onRows: () => undefined, onTick: () => undefined})).toBe("closed");
    vi.stubGlobal("fetch", vi.fn(async () => new Response(JSON.stringify({code: "realtime_limit", request_id: "r1"}), {status: 409, headers: {"content-type": "application/json"}})));
    await expect(runLogStream({}, {signal: new AbortController().signal}, {onRows: () => undefined, onTick: () => undefined})).rejects.toMatchObject({status: 409, code: "realtime_limit"});
    vi.unstubAllGlobals();
  });
});

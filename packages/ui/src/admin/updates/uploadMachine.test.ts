import {describe, expect, it} from "vitest";

import {matchesUpload, sendFile, STALL_LIMIT, UploadStalled, uploadOutcome} from "./uploadMachine.ts";

// p6-ops 10.2: the page upload sends 1 MiB chunks, each behind the fresh-code retry, and goes on from the chunk the server names.

const MIB = 1_048_576;
const SHA = "a".repeat(64);

/** A file of `size` bytes whose every byte is its chunk number, so a test can tell which slice a call carried. */
const fileOf = (size: number) => new Blob([new Uint8Array(size).map((_, i) => Math.floor(i / MIB) & 0xff)]);

type Log = {name: string; n?: number; bytes?: number}[];

function fakeApi(over: {chunk?: (n: number) => Promise<{next_chunk: number}> | {next_chunk: number}; createFails?: boolean} = {}) {
  const log: Log = [];
  const api = {
    async create(size: number, sha: string) {
      log.push({name: "create", bytes: size});
      expect(sha).toBe(SHA);
      if (over.createFails) throw new Error("create failed");
      return {id: "up-1", chunk_bytes: MIB};
    },
    async chunk(id: string, n: number, bytes: Blob) {
      expect(id).toBe("up-1");
      log.push({name: "chunk", n, bytes: bytes.size});
      return over.chunk ? await over.chunk(n) : {next_chunk: n + 1};
    },
    async finish(id: string) {
      expect(id).toBe("up-1");
      log.push({name: "finish"});
    },
  };
  return {api, log};
}

const direct = <T,>(run: () => Promise<T>) => run();

describe("sendFile", () => {
  it("creates the upload, sends each chunk in order with a shorter last one, and finishes", async () => {
    const {api, log} = fakeApi();
    const id = await sendFile({api, file: fileOf(2 * MIB + 10), sha256: SHA, call: direct});
    expect(id).toBe("up-1");
    expect(log).toEqual([{name: "create", bytes: 2 * MIB + 10}, {name: "chunk", n: 0, bytes: MIB}, {name: "chunk", n: 1, bytes: MIB}, {name: "chunk", n: 2, bytes: 10}, {name: "finish"}]);
  });

  it("sends a file of exactly one chunk as one full chunk", async () => {
    const {api, log} = fakeApi();
    await sendFile({api, file: fileOf(MIB), sha256: SHA, call: direct});
    expect(log.filter((l) => l.name === "chunk")).toEqual([{name: "chunk", n: 0, bytes: MIB}]);
  });

  it("puts every call behind `call`, so a lapsed fresh code repeats the same chunk and nothing else", async () => {
    const {api, log} = fakeApi();
    let lapse = true;
    const calls: string[] = [];
    // The page's `send`: the first chunk 1 is refused, the dialog "opens", a new code is typed and the same call runs again.
    const call = async <T,>(run: () => Promise<T>): Promise<T> => {
      calls.push("call");
      if (log.some((l) => l.name === "chunk" && l.n === 0) && lapse && !log.some((l) => l.name === "chunk" && l.n === 1)) {
        lapse = false;
        calls.push("fresh dialog");
      }
      return run();
    };
    await sendFile({api, file: fileOf(2 * MIB), sha256: SHA, call});
    // create + 2 chunks + finish, each through `call`, and one dialog between chunk 0 and chunk 1.
    expect(calls.filter((c) => c === "call")).toHaveLength(4);
    expect(calls).toContain("fresh dialog");
    expect(log.filter((l) => l.name === "chunk").map((l) => l.n)).toEqual([0, 1]);
  });

  it("resumes from the chunk the server holds: no create, and the chunks before it are not sent again", async () => {
    const {api, log} = fakeApi();
    await sendFile({api, file: fileOf(4 * MIB), sha256: SHA, resume: {id: "up-1", next_chunk: 2}, call: direct});
    expect(log.map((l) => l.name)).toEqual(["chunk", "chunk", "finish"]);
    expect(log.filter((l) => l.name === "chunk").map((l) => l.n)).toEqual([2, 3]);
  });

  it("goes on from the chunk the server names when that is not the next one (a repeated or an out-of-order chunk)", async () => {
    // The server already had chunk 1 and asks for 2 after the first answer.
    const {api, log} = fakeApi({chunk: (n) => ({next_chunk: n === 0 ? 2 : n + 1})});
    await sendFile({api, file: fileOf(3 * MIB), sha256: SHA, call: direct});
    expect(log.filter((l) => l.name === "chunk").map((l) => l.n)).toEqual([0, 2]);
  });

  it("stops with UploadStalled when the server keeps naming a chunk that is not ahead", async () => {
    const {api, log} = fakeApi({chunk: () => ({next_chunk: 0})});
    await expect(sendFile({api, file: fileOf(2 * MIB), sha256: SHA, call: direct})).rejects.toBeInstanceOf(UploadStalled);
    // The limit is a number of repeats, not a loop that runs for ever.
    expect(log.filter((l) => l.name === "chunk").length).toBe(STALL_LIMIT + 1);
    expect(log.some((l) => l.name === "finish")).toBe(false);
  });

  it("leaves the upload as it is when a chunk fails, and never finishes it", async () => {
    const {api, log} = fakeApi({
      chunk: (n) => {
        if (n === 1) throw new Error("network lost");
        return {next_chunk: n + 1};
      },
    });
    await expect(sendFile({api, file: fileOf(3 * MIB), sha256: SHA, call: direct})).rejects.toThrow("network lost");
    expect(log.some((l) => l.name === "finish")).toBe(false);
    // The next run starts from the server's own row.
    const second = fakeApi();
    await sendFile({api: second.api, file: fileOf(3 * MIB), sha256: SHA, resume: {id: "up-1", next_chunk: 1}, call: direct});
    expect(second.log.filter((l) => l.name === "chunk").map((l) => l.n)).toEqual([1, 2]);
  });

  it("sends nothing after an abort", async () => {
    const {api, log} = fakeApi();
    const controller = new AbortController();
    const call = async <T,>(run: () => Promise<T>): Promise<T> => {
      const result = await run();
      if (log.some((l) => l.name === "chunk")) controller.abort();
      return result;
    };
    await expect(sendFile({api, file: fileOf(3 * MIB), sha256: SHA, call, signal: controller.signal})).rejects.toBeDefined();
    expect(log.filter((l) => l.name === "chunk")).toHaveLength(1);
    expect(log.some((l) => l.name === "finish")).toBe(false);
  });

  it("does not start a chunk when the create fails", async () => {
    const {api, log} = fakeApi({createFails: true});
    await expect(sendFile({api, file: fileOf(MIB), sha256: SHA, call: direct})).rejects.toThrow("create failed");
    expect(log.map((l) => l.name)).toEqual(["create"]);
  });

  it("reports progress by chunk, ending at the whole file", async () => {
    const {api} = fakeApi();
    const seen: number[] = [];
    await sendFile({api, file: fileOf(2 * MIB + 5), sha256: SHA, call: direct, onProgress: (p) => seen.push(p.sentBytes)});
    expect(seen).toEqual([0, MIB, 2 * MIB, 2 * MIB + 5]);
  });
});

describe("matchesUpload", () => {
  const open = {state: "open" as const, size_bytes: 10, sha256: SHA};
  it("accepts the open upload of this very file", () => expect(matchesUpload(open, 10, SHA)).toBe(true));
  it("refuses another size, another hash, a closed upload and none", () => {
    expect(matchesUpload(open, 11, SHA)).toBe(false);
    expect(matchesUpload(open, 10, "b".repeat(64))).toBe(false);
    expect(matchesUpload({...open, state: "received"}, 10, SHA)).toBe(false);
    expect(matchesUpload({...open, state: "failed"}, 10, SHA)).toBe(false);
    expect(matchesUpload(null, 10, SHA)).toBe(false);
  });
});

describe("uploadOutcome", () => {
  // Catches a dialog that reads the newest row's state whatever upload it belongs to, and so shows an older file's refusal as this one's.
  it("answers for the followed upload only", () => {
    expect(uploadOutcome({id: "up-1", state: "failed"}, "up-1")).toBe("failed");
    expect(uploadOutcome({id: "up-1", state: "taken"}, "up-1")).toBe("taken");
    expect(uploadOutcome({id: "up-1", state: "received"}, "up-1")).toBe("checking");
    expect(uploadOutcome({id: "up-0", state: "failed"}, "up-1")).toBe("checking");
    expect(uploadOutcome(null, "up-1")).toBe("checking");
    expect(uploadOutcome(undefined, null)).toBe("checking");
  });
});

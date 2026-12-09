import {createHash} from "node:crypto";

import {describe, expect, it} from "vitest";

import {hashBlob, Sha256} from "./sha256.ts";

// The page hashes a bundle itself (p6-ops 10.2), so the digest it sends must be the one the server computes. Every case is checked against
// Node's own SHA-256, and against the published vectors of FIPS 180-4 so that a wrong shared mistake would still show.

const text = (s: string) => new TextEncoder().encode(s);
const reference = (bytes: Uint8Array) => createHash("sha256").update(bytes).digest("hex");

describe("Sha256", () => {
  it("matches the published vectors", () => {
    expect(new Sha256().update(text("")).digestHex()).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    expect(new Sha256().update(text("abc")).digestHex()).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(new Sha256().update(text("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")).digestHex()).toBe("248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  });

  it("hashes a million a's", () => {
    const hasher = new Sha256();
    const piece = new Uint8Array(1000).fill(0x61);
    for (let i = 0; i < 1000; i++) hasher.update(piece);
    expect(hasher.digestHex()).toBe("cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
  });

  it("gives the same digest however the input is cut, at every length around a block and a padding boundary", () => {
    const data = new Uint8Array(300).map((_, i) => (i * 31 + 7) & 0xff);
    for (const length of [0, 1, 54, 55, 56, 57, 63, 64, 65, 119, 120, 127, 128, 129, 300]) {
      const whole = data.subarray(0, length);
      const want = reference(whole);
      expect(new Sha256().update(whole).digestHex(), `whole ${length}`).toBe(want);
      for (const cut of [1, 7, 33, 64, 100]) {
        const hasher = new Sha256();
        for (let at = 0; at < length; at += cut) hasher.update(whole.subarray(at, Math.min(at + cut, length)));
        expect(hasher.digestHex(), `${length} in pieces of ${cut}`).toBe(want);
      }
    }
  });

  it("refuses to be used after its digest, so a reused hasher is not read as a new one", () => {
    const hasher = new Sha256().update(text("abc"));
    hasher.digestHex();
    expect(() => hasher.update(text("x"))).toThrow();
    expect(() => hasher.digestHex()).toThrow();
  });
});

describe("hashBlob", () => {
  it("reads a blob in slices, reports the progress and matches the reference over a slice boundary", async () => {
    // 9 MiB is two full 4 MiB slices and a short one.
    const bytes = new Uint8Array(9 * 1_048_576).map((_, i) => (i * 13 + (i >> 8)) & 0xff);
    const seen: number[] = [];
    const digest = await hashBlob(new Blob([bytes]), {onProgress: (done) => seen.push(done)});
    expect(digest).toBe(reference(bytes));
    expect(seen).toEqual([4 * 1_048_576, 8 * 1_048_576, 9 * 1_048_576]);
  });

  it("hashes an empty blob", async () => {
    expect(await hashBlob(new Blob([]))).toBe("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  });

  it("stops when the signal is aborted", async () => {
    const controller = new AbortController();
    controller.abort();
    await expect(hashBlob(new Blob([new Uint8Array(10)]), {signal: controller.signal})).rejects.toBeDefined();
  });
});

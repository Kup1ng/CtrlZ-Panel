// @vitest-environment jsdom
import {act, renderHook, waitFor} from "@testing-library/react";
import {describe, expect, it} from "vitest";

import {useDocsSearch} from "../src/search/useDocsSearch.ts";

// p7 11.4: the box is idle, loading, ready, or failed with a way to try again. A chunk that loads and then cannot be opened is the third
// state, not a box that says loading for ever.

describe("useDocsSearch", () => {
  it("is an error, and tries again, when the loaded chunk cannot be opened", async () => {
    let calls = 0;
    const load = () => {
      calls += 1;
      return Promise.resolve({default: null});
    };
    const {result} = renderHook(() => useDocsSearch("en", load));
    expect(result.current.status).toBe("idle");
    act(() => result.current.ensureLoaded());
    await waitFor(() => expect(result.current.status).toBe("error"));
    act(() => result.current.ensureLoaded());
    await waitFor(() => expect(calls).toBe(2));
    await waitFor(() => expect(result.current.status).toBe("error"));
  });

  it("is an error when the chunk cannot be fetched", async () => {
    const {result} = renderHook(() => useDocsSearch("en", () => Promise.reject(new Error("offline"))));
    act(() => result.current.ensureLoaded());
    await waitFor(() => expect(result.current.status).toBe("error"));
  });
});

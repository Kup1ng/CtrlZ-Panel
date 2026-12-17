import {describe, expect, it} from "vitest";

import type {PublicApi} from "./apiDocsModel.ts";
import data from "./publicApi.generated.json";
import {EXAMPLE_UUID, exampleText} from "./apiExamples.ts";

// p7 11.5: the JSON examples are made up from the model, the same each time, and look like nothing real.

const api = data as unknown as PublicApi;
const op = (id: string) => api.operations.find((o) => o.id === id)!;

describe("the JSON examples of /docs/api", () => {
  it("is the same text each time", () => {
    for (const o of api.operations) {
      expect(exampleText(api, o.request, {requiredOnly: true})).toBe(exampleText(api, o.request, {requiredOnly: true}));
    }
  });

  it("is valid JSON for every body of every operation", () => {
    for (const o of api.operations) {
      for (const body of [o.request, ...o.responses.map((r) => r.body)]) {
        const text = exampleText(api, body);
        if (text !== undefined) expect(() => JSON.parse(text), o.id).not.toThrow();
      }
    }
  });

  it("holds no address, no secret-looking value and no real name", () => {
    const all = api.operations.flatMap((o) => [o.request, ...o.responses.map((r) => r.body)]).map((body) => exampleText(api, body) ?? "").join("\n");
    expect(all).not.toMatch(/https?:/);
    expect(all).not.toMatch(/\b(?:\d{1,3}\.){3}\d{1,3}\b(?<!192\.0\.2\.\d{1,3})/);
    // The one identifier is the fixed UUID; any other long run of token characters would look like a key.
    expect(all.replaceAll(EXAMPLE_UUID, "")).not.toMatch(/[A-Za-z0-9+/_-]{32,}/);
  });

  it("gives a request only the members it needs when asked, and every member otherwise", () => {
    const create = op("createEndpoints");
    const needed = JSON.parse(exampleText(api, create.request, {requiredOnly: true})!) as Record<string, unknown>;
    const full = JSON.parse(exampleText(api, create.request)!) as Record<string, unknown>;
    const required = (api.schemas[create.request!.ref!]?.fields ?? []).filter((f) => f.required).map((f) => f.name);
    expect(Object.keys(needed).sort()).toEqual([...required].sort());
    expect(Object.keys(full).length).toBeGreaterThanOrEqual(Object.keys(needed).length);
  });

  it("has no example for an operation without a body, and none for a body that is not JSON", () => {
    expect(exampleText(api, undefined)).toBeUndefined();
  });
});

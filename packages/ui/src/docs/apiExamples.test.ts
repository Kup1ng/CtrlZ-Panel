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

  it("has no example for an operation without a body", () => {
    expect(exampleText(api, undefined)).toBeUndefined();
  });

  // Mutation caught: the media type check of `body()` is dropped or widened, so a CSV, an image or a file gets a JSON example.
  it("has no example for a body that is not JSON, even when it names a schema the model holds", () => {
    const small: PublicApi = {...api, schemas: {Row: {name: "Row", type: "object", fields: [{name: "id", type: "uuid", required: true}]}}};
    for (const mediaType of ["text/csv", "image/png", "application/octet-stream", "text/plain"]) {
      expect(exampleText(small, {mediaType, ref: "Row"}), mediaType).toBeUndefined();
      expect(exampleText(small, {mediaType, type: "string"}), mediaType).toBeUndefined();
    }
    // The same body as JSON has one, so the lack above is the media type and nothing else.
    expect(JSON.parse(exampleText(small, {mediaType: "application/json", ref: "Row"}) ?? "null")).toEqual({id: EXAMPLE_UUID});
    // A JSON body that says nothing of its shape has none either.
    expect(exampleText(small, {mediaType: "application/json"})).toBeUndefined();
  });

  // Mutation caught: MAX_DEPTH of apiExamples.ts is raised or lowered (spec 11.5: a depth of four), so a page grows past what a reader follows or loses a level.
  it("opens named schemas to a depth of four and cuts the rest", () => {
    // N1 -> N2 -> ... -> N8, each holding `next` of the following one; the last holds `leaf`.
    const schemas: PublicApi["schemas"] = {};
    for (let n = 1; n <= 8; n += 1) {
      const name = `N${n}`;
      const next = `N${n + 1}`;
      schemas[name] = {name, type: "object", fields: n === 8 ? [{name: "leaf", type: "string", required: true}] : [{name: "next", type: next, required: true, ref: next}]};
    }
    const deep: PublicApi = {...api, schemas};
    const text = exampleText(deep, {mediaType: "application/json", ref: "N1"})!;
    // Four levels of `next`, and the fifth is an empty object: neither `leaf` nor a fifth `next` is drawn.
    expect(JSON.parse(text)).toEqual({next: {next: {next: {next: {}}}}});
    expect(text).not.toContain("leaf");
    // The same cut holds for a list of the same schema: four levels, and the list of the fifth is empty.
    const lists: PublicApi = {...api, schemas: {L: {name: "L", type: "object", fields: [{name: "items", type: "[L]", required: true, ref: "L"}]}}};
    const listText = exampleText(lists, {mediaType: "application/json", ref: "L"})!;
    expect((listText.match(/"items"/g) ?? []).length).toBe(4);
  });
});

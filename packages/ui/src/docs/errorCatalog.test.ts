import {readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {ERROR_CODES, FIELD_ERROR_CODES} from "@ctrlz/api-client/errors.ts";

import type {PublicApi} from "./apiDocsModel.ts";
import data from "./publicApi.generated.json";
import {COMMON_FIELD_CODES, namedCodes, ROUTE_ERRORS} from "./errorCatalog.ts";

// p7 11.5: the error table of /docs/api is drawn from ROUTE_ERRORS, and this holds it to the codes of the client and to what the document says.

const api = data as unknown as PublicApi;
const messages = (lang: "fa" | "en") =>
  JSON.parse(readFileSync(path.resolve(import.meta.dirname, `../../../i18n/messages/${lang}/api.json`), "utf8")) as {errorTable: {codes: Record<string, string>; fields: Record<string, string>}};
const rows = new Set(ROUTE_ERRORS.map((row) => row.code));

describe("the error catalogue of /docs/api", () => {
  it("lists each code once, with a real HTTP error status", () => {
    expect(rows.size).toBe(ROUTE_ERRORS.length);
    for (const row of ROUTE_ERRORS) expect(row.status, row.code).toBeGreaterThanOrEqual(400);
  });

  it("holds only codes the api client knows", () => {
    expect(ROUTE_ERRORS.filter((row) => !(ERROR_CODES as readonly string[]).includes(row.code)).map((row) => row.code)).toEqual([]);
    expect(COMMON_FIELD_CODES.filter((code) => !(FIELD_ERROR_CODES as readonly string[]).includes(code))).toEqual([]);
  });

  it("has a row for every route code that an `Errors:` line of the document names", () => {
    const named = new Set(api.operations.flatMap((op) => namedCodes(op.description)));
    // A code that is also a field code (iranian_name, current_address) is a member of `fields`, not a route code, and so has no row.
    const fieldCodes = FIELD_ERROR_CODES as readonly string[];
    const missing = [...named].filter((code) => (ERROR_CODES as readonly string[]).includes(code) && !fieldCodes.includes(code) && !rows.has(code));
    expect(missing).toEqual([]);
  });

  it("finds the codes of an `Errors:` line and only those", () => {
    expect(namedCodes("Lists things `x`.\n\nErrors: `a_b`, `c` (`max_d` exceeded).")).toEqual(["a_b", "c", "max_d"]);
    expect(namedCodes("No such line with `a_b`.")).toEqual([]);
    expect(namedCodes(undefined)).toEqual([]);
  });

  it("has a meaning in both languages for every code and every common field code, and none without a code", () => {
    for (const lang of ["fa", "en"] as const) {
      const {codes, fields} = messages(lang).errorTable;
      expect(Object.keys(codes).sort(), lang).toEqual([...rows].sort());
      expect(Object.keys(fields).sort(), lang).toEqual([...COMMON_FIELD_CODES].sort());
      for (const text of [...Object.values(codes), ...Object.values(fields)]) expect(text.trim(), lang).not.toBe("");
    }
  });
});

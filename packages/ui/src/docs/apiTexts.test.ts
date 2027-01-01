import {readdirSync, readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {ERROR_CODES, FIELD_ERROR_CODES} from "@ctrlz/api-client/errors.ts";

import {buildTexts, problemsOf, readTexts} from "../../../api-client/scripts/gen-api-texts.mjs";
import type {PublicApi} from "./apiDocsModel.ts";
import data from "./publicApi.generated.json";
import generated from "./publicApiTexts.generated.json";

// p7 11.5 (T-457): a Persian text for each operation of /docs/api, and no text without an operation.

const api = data as unknown as PublicApi;
const DIR = path.resolve(import.meta.dirname, "../../../../content/fa/api");
const ids = api.operations.map((op) => op.id);
const files = readdirSync(DIR).filter((name) => name.endsWith(".mdx")).map((name) => name.slice(0, -4));

describe("the Persian texts of the API reference", () => {
  it("has a text for every operation of the document", () => {
    expect(ids.filter((id) => !files.includes(id))).toEqual([]);
  });

  it("has an operation for every text", () => {
    expect(files.filter((id) => !ids.includes(id))).toEqual([]);
  });

  it("is what the generator writes from the files, so the page shows the files", () => {
    expect(JSON.parse(JSON.stringify(generated))).toEqual(buildTexts(DIR));
  });

  it("holds only plain paragraphs and code spans, with Persian words", () => {
    expect(readTexts(DIR).problems).toEqual([]);
  });

  it("is refused by the generator when a text leaves that subset", () => {
    expect(problemsOf("")).not.toEqual([]);
    expect(problemsOf("English only.")).toContain("holds no Persian text");
    for (const bad of ["# \u0639\u0646\u0648\u0627\u0646", "\u0645\u062a\u0646 <b>x</b>", "\u0645\u062a\u0646 {x}", "\u0645\u062a\u0646 https://example.com", "\u0645\u062a\u0646 [x](y)", "- \u0645\u0648\u0631\u062f", "\u0645\u062a\u0646 `\u0628\u0627\u0632", "\u0645\u062a\u0646 **x**", "\u0645\u062a\u0646\u0007"]) {
      expect(problemsOf(bad), bad).not.toEqual([]);
    }
    expect(problemsOf("\u0645\u062a\u0646 `a<b` \u062f\u06cc\u06af\u0631")).toEqual([]);
  });

  it("names, between backticks, only things the document, the error lists or the paths have", () => {
    const literals = (type: string | undefined) => [...(type ?? "").matchAll(/"([^"]*)"/g)].map((m) => m[1]!);
    const names = new Set<string>([...ERROR_CODES, ...FIELD_ERROR_CODES]);
    const addField = (f: {name: string; type?: string}) => {
      names.add(f.name);
      literals(f.type).forEach((l) => names.add(l));
    };
    for (const [name, schema] of Object.entries(api.schemas)) {
      names.add(name);
      (schema.enum ?? []).forEach((v) => names.add(String(v)));
      literals(schema.type).forEach((l) => names.add(l));
      (schema.fields ?? []).forEach(addField);
    }
    for (const op of api.operations) {
      names.add(`${op.method} ${op.path}`);
      op.parameters.forEach(addField);
      (op.request?.fields ?? []).forEach(addField);
      for (const r of op.responses) (r.body?.fields ?? []).forEach(addField);
    }
    // Things the document does not list as members: a header the answer carries, a literal the description states, a name of a limit.
    for (const extra of ["X-Ctrlz-Truncated", ".ir", "root", "max_ddns_hosts", "max_endpoint_groups"]) names.add(extra);
    // Names a description gives and no listed member holds: a parameter of type string whose values are the registry ids, and the members of an inner
    // object, since the document lists the members of a schema and not those of an object inside it. Each is allowed in the text of its
    // own operation alone, and only while that operation still names it between backticks, so a renamed generator fails here.
    const stated: Record<string, string[]> = {getEndpointGenerator: ["linux-dot", "linux-doh"], getAnalyticsStatus: ["max", "cuts", "plan", "disk"]};
    for (const [id, values] of Object.entries(stated)) {
      const op = api.operations.find((o) => o.id === id);
      const said = [op?.description, ...(op?.parameters ?? []).map((f) => f.description)].join(" ");
      for (const value of values) expect(said, `${id} names ${value}`).toContain(`\`${value}\``);
    }
    const unknown: string[] = [];
    for (const [id, text] of Object.entries(generated.fa as Record<string, string>)) {
      for (const m of text.matchAll(/`([^`]*)`/g)) {
        const span = m[1]!;
        if (!/[A-Za-z]/.test(span) || names.has(span) || stated[id]?.includes(span) || /^[a-z]+\/[a-z0-9.+-]+$/.test(span)) continue;
        unknown.push(`${id}: ${span}`);
      }
    }
    expect(unknown).toEqual([]);
  });

  it("is a file with no raw control byte", () => {
    const control = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/;
    expect(files.filter((id) => control.test(readFileSync(path.join(DIR, `${id}.mdx`), "utf8")))).toEqual([]);
  });
});

import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {renderToString} from "react-dom/server";
import {describe, expect, it} from "vitest";

import apiEn from "../../../i18n/messages/en/api.json";
import apiFa from "../../../i18n/messages/fa/api.json";
import commonEn from "../../../i18n/messages/en/common.json";
import commonFa from "../../../i18n/messages/fa/common.json";
import {isError, type Field, type Operation, type PublicApi} from "./apiDocsModel.ts";
import data from "./publicApi.generated.json";
import {EXAMPLE_UUID, exampleText} from "./apiExamples.ts";
import {OperationBody} from "./ApiOperation.tsx";

// p7 11.5 (T-457): "one example for each answer of 2xx and 3xx, each a CopyBlock". apiExamples.test.ts holds the text of an example; this holds that the page
// draws it, under the label of its own answer, for each such answer and for no other. The rendering is the server render of the component, so a block is
// found by the name its `pre` carries (the label), and its text is read back out of the markup.

const real = data as unknown as PublicApi;

const field = (name: string, type: string, required = true): Field => ({name, type, required});
const json = (ref: string) => ({mediaType: "application/json", ref});
const operation = (id: string, method: Operation["method"], responses: Operation["responses"]): Operation => ({
  id,
  tag: "things",
  method,
  path: `/things/${id}`,
  summary: id,
  token: method === "GET" ? "read" : "write",
  parameters: [],
  responses,
});

// Three different answers of 2xx and 3xx with three different bodies, an answer with no body, and an error whose body must stay without an example.
const synthetic: PublicApi = {
  title: "t",
  version: "1",
  description: "",
  server: "/api/v1",
  tags: [{name: "things", description: ""}],
  shared: {},
  schemas: {
    Made: {name: "Made", type: "object", fields: [field("id", "uuid"), field("name", "string")]},
    Queued: {name: "Queued", type: "object", fields: [field("state", '"queued" | "done"')]},
    Moved: {name: "Moved", type: "object", fields: [field("target_domain", "string")]},
    Failure: {name: "Failure", type: "object", fields: [field("code", "string")]},
  },
  operations: [
    operation("makeThing", "POST", [
      {status: "201", body: json("Made")},
      {status: "202", body: json("Queued")},
      {status: "302", body: json("Moved")},
      {status: "204"},
      {status: "default", body: json("Failure")},
    ]),
    operation("readThing", "GET", [{status: "200", body: json("Queued")}, {status: "404", body: json("Failure")}]),
  ],
};

const render = (node: ReactNode, locale: "en" | "fa" = "en") =>
  renderToString(
    <NextIntlClientProvider locale={locale} messages={{api: locale === "en" ? apiEn : apiFa, common: locale === "en" ? commonEn : commonFa}}>
      {node}
    </NextIntlClientProvider>,
  );

const decode = (text: string) => text.replaceAll("&quot;", '"').replaceAll("&#x27;", "'").replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&amp;", "&");
const quote = (text: string) => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
/** The text of the copy block that carries `label`, read out of the markup, or `undefined` when the page draws none with that label. */
const blockOf = (html: string, label: string): string | undefined => {
  const match = new RegExp(`<pre[^>]*\\saria-label="${quote(label)}"[^>]*>([\\s\\S]*?)</pre>`).exec(html);
  return match?.[1] === undefined ? undefined : decode(match[1]);
};
const answerLabels = (html: string, prefix: string): string[] => [...html.matchAll(new RegExp(`<pre[^>]*\\saria-label="(${quote(prefix)}[^"]*)"`, "g"))].map((m) => m[1] ?? "");

const labelOf = (locale: "en" | "fa", status: string) => (locale === "en" ? apiEn : apiFa).reference.exampleResponse.replace("{status}", status);
const prefixOf = (locale: "en" | "fa") => labelOf(locale, "").trimEnd();

/** For each answer of an operation: a block under its own label holding the example of its own body when it is 2xx or 3xx with a JSON body, and no block otherwise. Returns how many were expected. */
function expectAnswers(op: Operation, api: PublicApi, locale: "en" | "fa" = "en"): number {
  const html = render(<OperationBody op={op} api={api} />, locale);
  let expected = 0;
  for (const response of op.responses) {
    const example = isError(response.status) ? undefined : exampleText(api, response.body);
    const block = blockOf(html, labelOf(locale, response.status));
    if (example === undefined) {
      expect(block, `${op.id} ${response.status}: no example for an error, or for an answer with no JSON body`).toBeUndefined();
      continue;
    }
    expected += 1;
    expect(block, `${op.id} ${response.status}: the example block is missing`).toBeDefined();
    expect(JSON.parse(block ?? "null"), `${op.id} ${response.status}`).toEqual(JSON.parse(example));
  }
  // Nothing else of that kind: every label on the page is one of the answers counted above.
  expect(answerLabels(html, prefixOf(locale)), op.id).toHaveLength(expected);
  return expected;
}

describe("the answer examples of an operation (spec 11.5)", () => {
  // Mutation caught: the `answers.find(...)` CopyBlock of ApiOperation.tsx is deleted, or is drawn for the wrong status, or is drawn for an error.
  it("draws one example for each 2xx and 3xx answer, under that answer's label, with the example of that answer's own body", () => {
    const html = render(<OperationBody op={synthetic.operations[0]!} api={synthetic} />);
    expect(JSON.parse(blockOf(html, "Example of the answer 201") ?? "null")).toEqual({id: EXAMPLE_UUID, name: "Example"});
    expect(JSON.parse(blockOf(html, "Example of the answer 202") ?? "null")).toEqual({state: "queued"});
    // A 3xx answer is drawn like a 2xx one.
    expect(JSON.parse(blockOf(html, "Example of the answer 302") ?? "null")).toEqual({target_domain: "example.com"});
    // An answer with no body, and an error whose body has a schema, get none.
    expect(blockOf(html, "Example of the answer 204")).toBeUndefined();
    expect(blockOf(html, "Example of the answer default")).toBeUndefined();
    expect(answerLabels(html, "Example of the answer")).toEqual(["Example of the answer 201", "Example of the answer 202", "Example of the answer 302"]);
  });

  // Mutation caught: the block drawn for the first answer of an operation only, or a status that is hard-coded, so a second operation with a 200 and a 404
  // gets the 201 example, or an error status gets one.
  it("does the same for an operation with a different answer, and gives an error status no example", () => {
    const html = render(<OperationBody op={synthetic.operations[1]!} api={synthetic} />);
    expect(JSON.parse(blockOf(html, "Example of the answer 200") ?? "null")).toEqual({state: "queued"});
    expect(blockOf(html, "Example of the answer 404")).toBeUndefined();
    expect(answerLabels(html, "Example of the answer")).toEqual(["Example of the answer 200"]);
  });

  // Mutation caught: the label of a block that is a literal English string, so the Persian interface names the answer in English.
  it("names the answer in Persian in the Persian interface", () => {
    const html = render(<OperationBody op={synthetic.operations[0]!} api={synthetic} />, "fa");
    expect(answerLabels(html, prefixOf("fa"))).toEqual([labelOf("fa", "201"), labelOf("fa", "202"), labelOf("fa", "302")]);
    expect(labelOf("fa", "201")).not.toBe(labelOf("en", "201"));
  });

  // Mutation caught: a CopyBlock that is drawn for only some operations of the real document, or only for the ones with a single answer.
  it("holds for the operations of the real document: createEndpoints (201), a read (200) and an operation with two answers (201 and 202)", () => {
    const byId = (id: string) => real.operations.find((o) => o.id === id);
    const read = real.operations.find((o) => o.method === "GET" && o.responses.some((r) => r.status === "200" && r.body?.mediaType === "application/json"));
    const two = byId("duplicateProfile");
    for (const op of [byId("createEndpoints"), read, two]) {
      expect(op, "an operation the document is expected to have").toBeDefined();
      expect(expectAnswers(op!, real), op!.id).toBeGreaterThan(0);
    }
    expect(expectAnswers(two!, real)).toBe(2);
  });

  // Mutation caught: an operation of the document whose 2xx or 3xx JSON body gets no block, or whose block is not the example of that body, in either language.
  it("holds for every operation of the document, in both languages", () => {
    let blocks = 0;
    for (const op of real.operations) {
      blocks += expectAnswers(op, real);
      expectAnswers(op, real, "fa");
    }
    expect(blocks).toBeGreaterThan(real.operations.length / 2);
  });
});

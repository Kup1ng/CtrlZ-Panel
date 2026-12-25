import {readdirSync, readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {actionMessageKey, AUDIT_ACTIONS, AUDIT_PARAM_KEYS, paramParts, PARAM_VALUE_MAX_CHARS, PARAMS_MAX_SHOWN} from "./auditView.ts";

// Spec 13.5. Audit params are shown as parts of text and numbers, never as HTML, and a long row is cut. The words for each action are in the messages.

describe("paramParts", () => {
  it("keeps scalars as they are and joins short lists with a comma", () => {
    expect(paramParts({method: "password", cleared: 1, kept: false, fields: ["a", "b"]}).parts).toEqual([
      {key: "method", value: "password"},
      {key: "cleared", value: 1},
      {key: "kept", value: false},
      {key: "fields", value: "a,b"},
    ]);
  });
  it("leaves markup as the characters it is", () => {
    expect(paramParts({note: "<b>x</b>"}).parts).toEqual([{key: "note", value: "<b>x</b>"}]);
  });
  it("cuts a very long value, with an ellipsis", () => {
    const [part] = paramParts({a: "x".repeat(250)}).parts;
    expect(String(part!.value).length).toBe(PARAM_VALUE_MAX_CHARS + 1);
    expect(String(part!.value).endsWith("…")).toBe(true);
  });
  it("shows at most a dozen parts and says how many it left out", () => {
    const many = Object.fromEntries(Array.from({length: PARAMS_MAX_SHOWN + 3}, (_, i) => [`k${i}`, i]));
    const {parts, hidden} = paramParts(many);
    expect(parts).toHaveLength(PARAMS_MAX_SHOWN);
    expect(hidden).toBe(3);
  });
  it("is empty for no params", () => {
    expect(paramParts({})).toEqual({parts: [], hidden: 0});
  });
});

describe("actionMessageKey", () => {
  it("maps a known action to its message path", () => {
    expect(actionMessageKey("node.approve")).toBe("audit.actions.node.approve");
    expect(actionMessageKey("node_enrollment.create")).toBe("audit.actions.node_enrollment.create");
  });
  it("knows nothing of a name the registry lacks", () => {
    expect(actionMessageKey("sms.gateway_put")).toBeNull();
  });
  it("lists every action once", () => {
    expect(new Set(AUDIT_ACTIONS).size).toBe(AUDIT_ACTIONS.length);
  });
});

describe("the words of the audit page", () => {
  const read = (lang: string) => JSON.parse(readFileSync(path.resolve(import.meta.dirname, "../../../../i18n/messages", lang, "admin.json"), "utf8")) as {audit: {actions: Record<string, Record<string, string>>; params: Record<string, string>}};
  it.each(["fa", "en"])("has a label for every action in %s", (lang) => {
    const {audit} = read(lang);
    for (const action of AUDIT_ACTIONS) {
      const [group, name] = action.split(".") as [string, string];
      expect(audit.actions[group]?.[name], action).toBeTruthy();
    }
  });
  it.each(["fa", "en"])("has a label for every param name in %s", (lang) => {
    const {audit} = read(lang);
    for (const key of AUDIT_PARAM_KEYS) expect(audit.params[key], key).toBeTruthy();
  });
});

describe("the list of actions", () => {
  // The registry in Go is what the server writes. A new admin event with no words here would show raw, and a name typed wrongly here would
  // offer a filter that finds nothing, so the two lists are held equal.
  it("is the set the Go registry of admin events writes", () => {
    const dir = path.resolve(import.meta.dirname, "../../../../../internal/auth/audit");
    const registry = readFileSync(path.join(dir, "registry.go"), "utf8");
    // Every source file of the package, so an event that a later package puts in a file of its own is read too, never left out by a list of names.
    const source = readdirSync(dir)
      .filter((f) => f.endsWith(".go") && !f.endsWith("_test.go"))
      .map((f) => readFileSync(path.join(dir, f), "utf8"))
      .join("\n");
    // AdminEvents() appends its own list to the lists of other files (p7UserEvents), so the zero values are read from the body of every
    // function the registry calls as well as from its own: reading the body alone passed with the nine events of B2 missing (INT22-r1-2).
    const bodyOf = (text: string, fn: string): string => {
      const at = text.indexOf(`func ${fn}()`);
      if (at < 0) return "";
      const rest = text.slice(at);
      return rest.slice(0, rest.indexOf("\n}\n"));
    };
    const own = bodyOf(registry, "AdminEvents");
    // The head of the function ("func AdminEvents()") matches the call pattern too: it is skipped, or the body is read twice and every action is listed twice.
    const appended = [...own.matchAll(/\b(\w+Events)\(\)/g)].filter((m) => m[1] !== "AdminEvents").map((m) => bodyOf(source, m[1]!));
    expect(appended.every((b) => b !== "")).toBe(true);
    const types = [own, ...appended].flatMap((b) => [...b.matchAll(/\b([A-Za-z]+)\{\}/g)].map((m) => m[1]!));
    const names = new Map([...source.matchAll(/func \((\w+)\) Action\(\) string\s*\{\s*return "([^"]+)"/g)].map((m) => [m[1]!, m[2]!]));
    const written = types.map((t) => names.get(t));
    expect(written.filter((n) => n === undefined)).toEqual([]);
    expect([...AUDIT_ACTIONS].sort()).toEqual([...(written as string[])].sort());
  });
});

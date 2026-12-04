import {describe, expect, it} from "vitest";

import {jsonErrorAt} from "./jsonError.ts";

// p4b-proxy 14.1: the editor names the line and the column of a syntax error.

describe("jsonErrorAt", () => {
  it("is absent for text that is JSON, whole or indented", () => {
    for (const ok of ['{"a":1}', '  {\n "a": [1, 2.5e3, -0, true, false, null, "x\\u00e9\\n"]\n}\n', "[]", "{}", '"s"']) expect(jsonErrorAt(ok), ok).toBeUndefined();
  });

  it("names the line and the column of the first character that is not", () => {
    expect(jsonErrorAt('{\n  "a": 1,\n  "b": ,\n}')).toEqual({line: 3, column: 8});
    expect(jsonErrorAt('{"a": 1,}')).toEqual({line: 1, column: 9});
    expect(jsonErrorAt("{'a': 1}")).toEqual({line: 1, column: 2});
    expect(jsonErrorAt('{"a": 1} x')).toEqual({line: 1, column: 10});
    expect(jsonErrorAt('{"a": 01}')).toEqual({line: 1, column: 8});
    expect(jsonErrorAt('{"a": "\\u12G4"}')).toEqual({line: 1, column: 12});
  });

  it("gives the end of the text for one that stops too soon", () => {
    expect(jsonErrorAt('{"a": [1, 2')).toEqual({line: 1, column: 12});
    expect(jsonErrorAt("")).toEqual({line: 1, column: 1});
  });

  it("is too deep past 64 levels", () => {
    expect(jsonErrorAt("[".repeat(66) + "]".repeat(66))).toBeDefined();
    expect(jsonErrorAt("[".repeat(60) + "]".repeat(60))).toBeUndefined();
  });

  it("agrees with JSON.parse on what is JSON", () => {
    for (const text of ['{"a":}', "[1,]", '{"a":1 "b":2}', "nul", "tru", '"a\nb"', "-", "1.", ".5", "[[[[1]]]]", '{"a":{"b":[{}]}}', '{"a":1e}', "01"]) {
      let parses = true;
      try {
        JSON.parse(text);
      } catch {
        parses = false;
      }
      expect(jsonErrorAt(text) === undefined, JSON.stringify(text)).toBe(parses);
    }
  });
});

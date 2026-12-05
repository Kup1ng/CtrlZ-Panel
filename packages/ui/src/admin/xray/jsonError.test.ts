import {describe, expect, it} from "vitest";

import {jsonErrorAt, jsonErrorInBox} from "./jsonError.ts";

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

describe("jsonErrorInBox", () => {
  it("agrees with jsonErrorAt on text that has nothing to clean", () => {
    for (const text of ['{\n  "a": 1,\n  "b": ,\n}', '{"a": 1,}', '{"a": [1, 2']) expect(jsonErrorInBox(text), text).toEqual(jsonErrorAt(text));
    expect(jsonErrorInBox('{"a": 1}')).toBeUndefined();
  });

  it("names the line and the column in the text on screen, not in the cleaned text", () => {
    // Two blank lines and an indent come off the start before the text is judged; the error is on line 5 of the box, not line 3.
    expect(jsonErrorInBox('\n\n  {\n  "a": 1,\n  "b": ,\n}')).toEqual({line: 5, column: 8});
    // A mark that the cleaning drops sits before the error in its line: the column counts it, as the box does.
    expect(jsonErrorInBox('{"a": 1,\u200b "b": ,}')).toEqual({line: 1, column: 16});
    // Text that is JSON once cleaned has no error, whatever the box holds around it.
    expect(jsonErrorInBox('\n\u200b {"a"\u2066: 1}\n\n')).toBeUndefined();
    // Text that stops too soon is placed after its last character, not after the blank lines that follow it.
    expect(jsonErrorInBox('{"a": 1,\n\n\n')).toEqual({line: 1, column: 9});
  });
});

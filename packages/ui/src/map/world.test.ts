import {readFileSync} from "node:fs";
import {join} from "node:path";

import {COUNTRY_CODES} from "@ctrlz/i18n/countries.ts";
import {describe, expect, it} from "vitest";

import world from "./world.json";

// The map is our own drawing (spec p5-analytics 8.5): one path per ISO country it claims, and nothing in it that could load from outside.
const {paths} = world as {viewBox: string; width: number; height: number; paths: Record<string, string>};
const codes = Object.keys(paths);

describe("map/world.json", () => {
  it("holds one path for each ISO code it claims, and every code is one of ours", () => {
    expect(codes.length).toBeGreaterThan(150);
    expect(new Set(codes).size).toBe(codes.length);
    for (const code of codes) expect(COUNTRY_CODES as readonly string[], code).toContain(code);
    // The countries the product is built around must have a shape.
    for (const code of ["IR", "US", "DE", "TR", "AE", "GB", "RU", "FR", "NL", "JP"]) expect(codes, code).toContain(code);
  });

  it("draws every path from move, line, horizontal, vertical and close commands only, inside the drawing", () => {
    const [, , w, h] = world.viewBox.split(" ").map(Number);
    expect(w).toBe(world.width);
    expect(h).toBe(world.height);
    for (const [code, d] of Object.entries(paths)) {
      expect(d, code).toMatch(/^M-?\d+ -?\d+[MmLlHhVvZz\d\s-]*z$/);
      expect(d, code).not.toMatch(/[^MlhvzM\d\s-]/);
      // Walk the path: no point may leave the box by more than a few units of rounding.
      let x = 0;
      let y = 0;
      for (const m of d.matchAll(/([Mlhv])(-?\d+)(?: (-?\d+))?/g)) {
        const [, c, a, b] = m;
        if (c === "M") [x, y] = [Number(a), Number(b)];
        else if (c === "l") [x, y] = [x + Number(a), y + Number(b)];
        else if (c === "h") x += Number(a);
        else y += Number(a);
        expect(x, `${code} x`).toBeGreaterThanOrEqual(-2);
        expect(x, `${code} x`).toBeLessThanOrEqual(w! + 2);
        expect(y, `${code} y`).toBeGreaterThanOrEqual(-2);
        expect(y, `${code} y`).toBeLessThanOrEqual(h! + 2);
      }
    }
  });

  it("names no external address: no scheme, no protocol-relative URL, no url() and no element", () => {
    const text = readFileSync(join(import.meta.dirname, "world.json"), "utf8");
    expect(text).not.toMatch(/https?:|\/\/|url\(|<|@import|data:|blob:/i);
    // The only strings are the viewBox, the source note and the path data.
    expect(Object.keys(world).sort()).toEqual(["height", "paths", "source", "viewBox", "width"]);
  });
});

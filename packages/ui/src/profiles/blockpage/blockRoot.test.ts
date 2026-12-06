import {readFileSync} from "node:fs";
import path from "node:path";

import {describe, expect, it} from "vitest";

import {CERT_SYSTEMS} from "../../docs/CertGuideScreen.tsx";
import {groupedFingerprint} from "./BlockRootCard.tsx";

const rules = (lang: "fa" | "en") =>
  JSON.parse(readFileSync(path.resolve(import.meta.dirname, `../../../../i18n/messages/${lang}/rules.json`), "utf8")) as {
    certGuide: {os: Record<string, {name: string; steps: Record<string, string>; remove: string; ignore: string}>};
  };

describe("the fingerprint of the root", () => {
  it("is shown in capital letters in groups of two digits", () => {
    expect(groupedFingerprint("0a1b2c")).toBe("0A:1B:2C");
    expect(groupedFingerprint("")).toBe("");
  });
});

describe("the certificate guide (T-459)", () => {
  it("has the six systems of the spec, each with steps, how to remove it and who ignores a certificate, in both languages", () => {
    expect([...CERT_SYSTEMS]).toEqual(["windows", "android", "ios", "macos", "linux", "firefox"]);
    for (const lang of ["fa", "en"] as const) {
      const os = rules(lang).certGuide.os;
      expect(Object.keys(os).sort(), lang).toEqual([...CERT_SYSTEMS].sort());
      for (const id of CERT_SYSTEMS) {
        expect(Object.keys(os[id]!.steps).length, `${lang} ${id}`).toBeGreaterThanOrEqual(3);
        expect(os[id]!.remove.length, `${lang} ${id}`).toBeGreaterThan(10);
        expect(os[id]!.ignore.length, `${lang} ${id}`).toBeGreaterThan(10);
      }
    }
  });

  it("never links outside the panel: no address in a step", () => {
    for (const lang of ["fa", "en"] as const) {
      for (const [id, os] of Object.entries(rules(lang).certGuide.os)) {
        for (const text of [...Object.values(os.steps), os.remove, os.ignore]) expect(text, `${lang} ${id}`).not.toMatch(/https?:\/\//);
      }
    }
  });
});

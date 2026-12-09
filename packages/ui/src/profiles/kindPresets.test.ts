import {describe, expect, it} from "vitest";

import seed from "../../../../migrations/seed/profile_presets.json";
import enProfiles from "../../../i18n/messages/en/profiles.json";
import faProfiles from "../../../i18n/messages/fa/profiles.json";
import {KIND_PRESETS} from "./kindPresets.ts";

type SeedContent = {filters: {id: string; enabled: boolean; mode?: string}[]; options: Record<string, unknown>};

describe("the templates of the Add dialog (FE-15)", () => {
  it("say what the seeded profile_presets rows switch on, filter by filter and option by option", () => {
    const rows = seed.rows as unknown as [string, SeedContent][];
    expect(rows.map(([kind]) => kind).sort()).toEqual(Object.keys(KIND_PRESETS).sort());
    for (const [kind, content] of rows) {
      const preset = KIND_PRESETS[kind as keyof typeof KIND_PRESETS];
      expect(preset.filters, kind).toEqual(content.filters.filter((f) => f.enabled).map((f) => (f.mode ? {id: f.id, mode: f.mode} : {id: f.id})));
      expect([...preset.options].sort(), kind).toEqual(Object.keys(content.options).sort());
    }
  });

  it("have a name and a text in both languages", () => {
    for (const kind of Object.keys(KIND_PRESETS)) {
      for (const messages of [enProfiles, faProfiles]) {
        const entry = (messages.kinds as Record<string, {name: string; text: string}>)[kind];
        expect(entry?.name, kind).toBeTruthy();
        expect(entry?.text, kind).toBeTruthy();
      }
    }
  });
});

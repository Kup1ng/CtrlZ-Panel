import type {ProfileKind} from "@ctrlz/api-client/hooks/profiles.ts";

// What each starting template switches on (FE-15, PR-12): the filters with their modes and the options of the seven `profile_presets` rows
// (`migrations/seed/profile_presets.json`), so the Add dialog can say it before the profile is made. The seed is the server's truth and this is
// a copy for the words; `kindPresets.test.ts` reads the seed and fails when the two differ. The Default Rule of VPN replacement is the one
// option that carries a value, and it is named by its own words (`dialogs.add.defaultRuleAuto`).

export type KindPreset = {
  filters: readonly {id: string; mode?: string}[];
  options: readonly string[];
};

export const KIND_PRESETS: Readonly<Record<ProfileKind, KindPreset>> = {
  custom: {filters: [], options: []},
  developer: {filters: [{id: "ads-trackers", mode: "relaxed"}, {id: "malware", mode: "relaxed"}, {id: "phishing"}], options: []},
  gaming: {filters: [{id: "ads-trackers", mode: "relaxed"}, {id: "malware", mode: "balanced"}, {id: "phishing"}], options: []},
  kids: {
    filters: [
      {id: "ads-trackers", mode: "balanced"},
      {id: "adult", mode: "strict"},
      {id: "dating"},
      {id: "drugs"},
      {id: "gambling"},
      {id: "malware", mode: "strict"},
      {id: "phishing"},
      {id: "torrents"},
      {id: "vpn-dns"},
    ],
    options: ["safe_search", "restricted_youtube"],
  },
  privacy: {filters: [{id: "ads-trackers", mode: "strict"}, {id: "iot-telemetry"}, {id: "malware", mode: "balanced"}, {id: "phishing"}], options: ["block_exfiltration", "rebind_protection"]},
  productivity: {
    filters: [{id: "ads-trackers", mode: "balanced"}, {id: "clickbait"}, {id: "dating"}, {id: "gambling"}, {id: "games"}, {id: "malware", mode: "balanced"}, {id: "phishing"}, {id: "social"}],
    options: [],
  },
  vpn_replacement: {filters: [{id: "ads-trackers", mode: "relaxed"}, {id: "malware", mode: "balanced"}, {id: "phishing"}], options: ["default_rule"]},
};

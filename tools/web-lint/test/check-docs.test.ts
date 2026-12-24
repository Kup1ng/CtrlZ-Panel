import {readFileSync} from "node:fs";
import {join} from "node:path";

import {describe, expect, it} from "vitest";

import {checkDocs, checkSource, checkSvg, clientRuleProblems, linkProblems, textProblems} from "../check-docs.mjs";

// p7 11.2 and 13.2 X10. Every rule is shown failing on a sample that breaks it, and the page that follows every rule is shown passing, so
// a rule that stops firing, or one that fires on everything, is a red test. The real content of the repository is the last case.

// A heading as a page writes it: the id after the title, with both braces escaped (MDX reads a bare brace as an expression).
const h = (depth: number, text: string, id: string) => `${"#".repeat(depth)} ${text} \\{#${id}\\}`;
const ROUTES = ["/profiles", "/docs/api", "/endpoints/[id]"];
const IMAGES = new Set(["dns-path"]);
const LICENCES = {"dns-path": {licence: "own"}};

const page = (...parts: string[]) => parts.join("\n\n") + "\n";
const check = (source: string) => checkSource(source, {file: "p.mdx", images: IMAGES, licences: LICENCES});
const FENCE = "`".repeat(3);
const fenced = (line: string) => [FENCE, line, FENCE].join("\n");
const GOOD = page(h(1, "Title", "title"), "Some words of the page.", h(2, "Part", "part"), "More words and a [link](/profiles).");

describe("a page that follows every rule", () => {
  it("has no finding, and the reader reports what is in it", () => {
    const {problems, info} = check(
      page(
        h(1, "Title", "title"),
        "Words with <Tech>192.0.2.53</Tech> in them.",
        h(2, "Steps", "steps"),
        "<Steps>\n\n1. one\n2. two\n3. three\n\n</Steps>",
        "```\nnslookup blocked.example.test\n```",
        '<Figure name="dns-path" alt="A path" caption="One query" />',
        '<SetupSteps platform="windows" version="11" />',
        '<Values keys="dns1 dns2" />',
        '<Note>\n  A note.\n</Note>',
        "See [the part](#steps) and [the API](/docs/api#x).",
      ),
    );
    expect(problems).toEqual([]);
    expect(info.headings).toEqual([
      {depth: 1, id: "title"},
      {depth: 2, id: "steps"},
    ]);
    expect(info.steps).toEqual([3]);
    expect(info.samples).toBe(1);
    expect(info.figures).toEqual(["dns-path"]);
    expect(info.setup).toEqual(["windows@11"]);
  });
});

describe("what a page may not contain", () => {
  const refused: [string, string, RegExp][] = [
    ["an import", page(h(1, "T", "t"), 'import X from "x"', "Words."), /import and export/],
    ["an export", page(h(1, "T", "t"), "export const a = 1", "Words."), /import and export/],
    ["an expression", page(h(1, "T", "t"), "Words {1 + 1} here."), /expression/],
    ["a raw HTML element", page(h(1, "T", "t"), "<div>Words</div>"), /raw HTML <div>/],
    ["a raw HTML anchor", page(h(1, "T", "t"), '<a href="/profiles">Words</a>'), /raw HTML <a>/],
    ["an unknown component", page(h(1, "T", "t"), "<Banner>Words</Banner>"), /not a component/],
    ["a fragment", page(h(1, "T", "t"), "<>Words</>"), /fragment/],
    ["an attribute that a component does not take", page(h(1, "T", "t"), '<Note className="x">Words</Note>'), /no attribute "className"/],
    ["an attribute written as an expression", page(h(1, "T", "t"), "<Tech title={1}>Words</Tech>"), /text attributes/],
    ["a Markdown image", page(h(1, "T", "t"), "![alt](/a.svg) and words"), /Figure/],
    ["a link that leaves the panel", page(h(1, "T", "t"), "Words [x](https://real.org/a)."), /leaves the panel/],
    ["a protocol-relative link", page(h(1, "T", "t"), "Words [x](//real.org/a)."), /leaves the panel/],
    ["a mail link", page(h(1, "T", "t"), "Words [x](mailto:a@b)."), /leaves the panel/],
    ["a heading with no explicit id", page(h(1, "T", "t"), "## Part", "Words."), /explicit id/],
    ["a heading id used twice", page(h(1, "T", "t"), h(2, "A", "a"), "Words.", h(2, "B", "a")), /used twice/],
    ["an id that is not lower-case words", page(h(1, "T", "t"), h(2, "A", "Bad_Id"), "Words."), /lower-case words/],
    ["a second level-one heading", page(h(1, "T", "t"), "Words.", h(1, "U", "u")), /one level-one heading/],
    ["a page that starts below level one", page(h(2, "A", "a"), "Words."), /one level-one heading/],
    ["a Steps with no numbered list", page(h(1, "T", "t"), "<Steps>\n\n- a\n- b\n\n</Steps>"), /numbered list/],
    ["a Figure without alternative text", page(h(1, "T", "t"), '<Figure name="dns-path" alt="" />'), /alternative text/],
    ["a Figure of a drawing that is not there", page(h(1, "T", "t"), '<Figure name="nope" alt="x" />'), /not in content\/images/],
    ["a page with a title and nothing else", page(h(1, "T", "t")), /empty/],
    ["an http: address in text", page(h(1, "T", "t"), "Words http://example.test/a."), /http: address/],
    ["a real https address in a sample", page(h(1, "T", "t"), "```\ncurl https://real.org/a\n```"), /not a reserved example name/],
    ["an address of an installation", page(h(1, "T", "t"), "Words 8.8.4.4 here."), /not in a documentation/],
    ["a fingerprint", page(h(1, "T", "t"), "Words 0123456789abcdef0123456789abcdef here."), /long hex/],
    ["an address in an attribute", page(h(1, "T", "t"), '<Code text="dig @8.8.4.4 example.test" />'), /not in a documentation/],
    ["a sample that turns the certificate check off", page(h(1, "T", "t"), "```\ncurl -k https://dns.example.test\n```"), /certificate check/],
    ["an expression in a heading", page(h(1, "T", "t"), "## Part {1 + 1} \\{#part\\}", "Words."), /expression/],
    ["a Markdown image in a heading", page(h(1, "T", "t"), "## ![x](https://real.org/a.png) \\{#part\\}", "Words."), /Figure/],
    ["a raw element in a heading", page(h(1, "T", "t"), '## <img src="https://real.org/a.png" /> \\{#part\\}', "Words."), /raw HTML <img>/],
    ["a link out of the panel in a heading", page(h(1, "T", "t"), "## [x](https://real.org/a) \\{#part\\}", "Words."), /leaves the panel/],
    ["a step that turns the certificate check off", page(h(1, "T", "t"), "<Steps>\n\n1. Run curl -k https://dns.example.test now\n2. Done\n\n</Steps>"), /certificate check/],
    ["a step that puts the fallback first", page(h(1, "T", "t"), "<Steps>\n\n1. Enter the fallback address first, then the main address\n2. Done\n\n</Steps>"), /fallback address is named before/],
    ["inline code that turns the check off", page(h(1, "T", "t"), "Run `curl --insecure https://dns.example.test` to try."), /certificate check/],
    ["a paragraph that sets Private DNS to opportunistic", page(h(1, "T", "t"), "Set Private DNS to opportunistic and go on."), /private DNS mode/],
    ["a sample with Windows AllowFallbackToUdp true", page(h(1, "T", "t"), fenced("Add-DnsClientDohServerAddress -ServerAddress 192.0.2.53 -AllowFallbackToUdp $True")), /AllowFallbackToUdp/],
    ["a Code sample with DnsOverHttpsMode automatic", page(h(1, "T", "t"), '<Code text="DnsOverHttpsMode = automatic" />'), /DnsOverHttpsMode/],
    ["a sample with Firefox network.trr.mode 2", page(h(1, "T", "t"), fenced("user_pref(\"network.trr.mode\", 2);")), /network.trr.mode/],
    ["a sample with a Firefox policy that has Fallback true", page(h(1, "T", "t"), fenced("\"Fallback\": true")), /Fallback true/],
    ["a sentence that tells the reader to choose Increased Protection", page(h(1, "T", "t"), "Choose Increased Protection in the Firefox settings."), /Increased Protection/],
    ["a Values that names dns2 before dns1", page(h(1, "T", "t"), '<Values keys="dns2 dns1" />'), /dns2 before dns1/],
    ["MDX that does not parse", page(h(1, "T", "t"), "<Note>Words"), /does not read it/],
  ];
  it.each(refused)("refuses %s", (_name, source, finding) => {
    const {problems} = check(source);
    expect(problems.join("\n")).toMatch(finding);
  });

  it("still passes the same page without the thing, so each refusal above is about that thing alone", () => {
    expect(check(GOOD).problems).toEqual([]);
  });
});

describe("textProblems", () => {
  it("lets through the names and ranges that exist for examples", () => {
    for (const text of ["https://dns.example.test/dns-query", "https://example.com", "host.example", "192.0.2.53", "198.51.100.7", "203.0.113.1", "10.1.2.3", "192.168.1.1", "172.16.0.1", "127.0.0.1", "version 1.2.3.4.5"]) {
      expect(textProblems(text, "w"), text).toEqual([]);
    }
  });
  it("does not read the punctuation after an address as part of its host", () => {
    for (const text of ["sign in at https://admin.example.com, change the password", "https://admin.example.com.", "https://admin.example.com:443; then", "https://admin.example.com\u060c"]) {
      expect(textProblems(text, "w"), text).toEqual([]);
    }
    expect(textProblems("sign in at https://real.host.com, change the password", "w")).toEqual(["w: the address https://real.host.com is not a reserved example name"]);
  });
  it("refuses a public address, a real host, a key id and a fingerprint", () => {
    for (const text of ["1.1.1.1", "172.32.0.1", "https://dns.google/dns-query", "key 0123456789abcdef", "AA:BB:CC:DD:EE:FF:00:11:22", "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCD"]) {
      expect(textProblems(text, "w"), text).not.toEqual([]);
    }
  });
});

describe("clientRuleProblems (SC 8a.8)", () => {
  it("refuses a sample that turns the check off, a plain fallback and the fallback named first", () => {
    for (const text of ["curl -k https://dns.example.test", "wget --no-check-certificate x", "DNSOverTLS=opportunistic", "DNSOverTLS=no", "fallback and then main address"]) {
      expect(clientRuleProblems(text, "w"), text).not.toEqual([]);
    }
  });
  it("lets through the strict mode and the main address first", () => {
    for (const text of ["DNSOverTLS=yes", "main address, then the fallback address", "DNS1 then DNS2"]) expect(clientRuleProblems(text, "w"), text).toEqual([]);
  });
});

describe("clientRuleProblems, the Never column of the client table (SC 8a.8)", () => {
  const never = [
    "Add-DnsClientDohServerAddress -ServerAddress 192.0.2.53 -AllowFallbackToUdp $True",
    '"DnsOverHttpsMode": "automatic"',
    'user_pref("network.trr.mode", 2);',
    "network.trr.mode = 1",
    '"Fallback": true',
  ];
  const strict = ["-AllowFallbackToUdp $False", '"DnsOverHttpsMode": "secure"', "network.trr.mode = 3", '"Fallback": false', "network.trr.mode = 12"];
  it("refuses each setting in a sample, whatever the words around it", () => {
    for (const text of never) expect(clientRuleProblems(text, "w"), text).not.toEqual([]);
    // Prose is judged by sentence: a setting name holds full stops, and they do not end the sentence.
    expect(clientRuleProblems("Set network.trr.mode = 2. Then go on.", "w", {prose: true})).not.toEqual([]);
  });
  it("lets through the strict value of each, and a sentence that only warns against the setting", () => {
    for (const text of strict) expect(clientRuleProblems(text, "w"), text).toEqual([]);
    for (const text of ["Never set network.trr.mode to 2. Use 3.", "Do not choose Increased Protection.", "Do not use -AllowFallbackToUdp $True here."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).toEqual([]);
    }
  });
});

describe("clientRuleProblems in prose", () => {
  it("lets through a sentence that only says the fallback comes after the main address", () => {
    for (const text of ["The fallback address follows the main address.", "Enter the main address, then the fallback address.", "DNS1 is the main address and DNS2 the fallback."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).toEqual([]);
    }
  });
  it("refuses a sentence that puts the fallback first", () => {
    for (const text of ["First enter the fallback address, then the main address.", "Fill the fallback before the main address."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).not.toEqual([]);
    }
  });
});

describe("clientRuleProblems in prose, round 2 of p7 A1", () => {
  it("reads a sentence that is wrapped in the source as one sentence (P7A1-r2-1)", () => {
    for (const text of ["Enter the fallback address first,\nthen the main address.", "Fill the fallback\nbefore the main address."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).not.toEqual([]);
    }
    expect(clientRuleProblems("Enter the main address,\nthen the fallback address.", "w", {prose: true})).toEqual([]);
    // A sample is still read line by line: two lines are two samples.
    expect(clientRuleProblems("fallback\nmain", "w")).toEqual([]);
  });

  it("lets a warning name the Private DNS mode it forbids, and refuses the instruction to choose it (P7A1-r2-2)", () => {
    for (const text of [
      "Do not set Private DNS to Off or Automatic.",
      "Never choose Private DNS as Off.",
      "If Private DNS is set to Off, your queries are not encrypted.",
      "Private DNS is set to Off on some phones.",
      "\u0627\u06af\u0631 Private DNS \u0631\u0648\u06cc Off \u0628\u0627\u0634\u062f \u0631\u0645\u0632\u0646\u06af\u0627\u0631\u06cc \u0627\u0646\u062c\u0627\u0645 \u0646\u0645\u06cc\u200c\u0634\u0648\u062f.",
    ]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).toEqual([]);
    }
    for (const text of ["Turn private DNS to off.", "Set Private DNS to Opportunistic", "Make sure Private DNS is set to Off.", "Set Private DNS mode off,\nthen continue."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).not.toEqual([]);
    }
    // A sample or an attribute is refused whatever its words.
    expect(clientRuleProblems("Private DNS is set to Off", "w")).not.toEqual([]);
  });

  it("reads a Persian statement by whole words, and a condition or negation only in the clause that holds the mode (P7A1-r3-1, r3-2)", () => {
    // `استفاده` (use) holds `است`, and a Persian instruction has no `باید`: neither makes the sentence a statement.
    const persianInstructions = [
      "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0628\u06af\u0630\u0627\u0631\u06cc\u062f \u0648 \u0627\u0632 \u0622\u0646 \u0627\u0633\u062a\u0641\u0627\u062f\u0647 \u06a9\u0646\u06cc\u062f.",
      "\u0648\u0642\u062a\u06cc \u0628\u0647 \u0635\u0641\u062d\u0647 \u0631\u0633\u06cc\u062f\u06cc\u060c Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0642\u0631\u0627\u0631 \u062f\u0647\u06cc\u062f.",
      "Private DNS \u0631\u0627 \u062f\u0633\u062a\u06cc \u0631\u0648\u06cc Off \u062a\u0646\u0638\u06cc\u0645 \u06a9\u0646\u06cc\u062f.",
    ];
    // A condition or "so that" ahead of the instruction does not clear it.
    const englishInstructions = ["Set it so that Private DNS is Off.", "When you reach the screen, set Private DNS to Off.", "When asked, set Private DNS to Off."];
    for (const text of [...persianInstructions, ...englishInstructions]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).not.toEqual([]);
    }
    // The statements and the warnings stay clear, also in Persian with a whole-word `است` or a negative verb after the mode.
    for (const text of ["Private DNS \u0631\u0648\u06cc Off \u0627\u0633\u062a.", "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0646\u06af\u0630\u0627\u0631\u06cc\u062f.", "If Private DNS is Off, nothing is encrypted."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).toEqual([]);
    }
  });

  it("reads the Persian verbs of two words as an instruction even when a statement word is in the same clause (P7A1-r4-1)", () => {
    // Each sample has `باشد` (a statement word) in the clause of the mode, so only the instruction verb keeps the sentence refused.
    for (const text of [
      "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0642\u0631\u0627\u0631 \u062f\u0647\u06cc\u062f \u062a\u0627 \u0628\u0627\u0634\u062f",
      "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u062a\u0646\u0638\u06cc\u0645 \u06a9\u0646\u06cc\u062f \u062a\u0627 \u0628\u0627\u0634\u062f",
      "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0627\u0646\u062a\u062e\u0627\u0628 \u06a9\u0646\u06cc\u062f \u062a\u0627 \u0628\u0627\u0634\u062f",
      "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0641\u0639\u0627\u0644 \u06a9\u0646\u06cc\u062f \u062a\u0627 \u0628\u0627\u0634\u062f",
      "Private DNS \u0631\u0627 \u0631\u0648\u06cc Off \u0628\u06af\u0630\u0627\u0631\u06cc\u062f \u062a\u0627 \u0628\u0627\u0634\u062f",
    ]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).not.toEqual([]);
    }
  });

  it("refuses Private DNS \"Automatic\" in every form that Off and Opportunistic are refused in (P7A1-r4-2)", () => {
    for (const text of ["Make sure Private DNS is Automatic.", "Make sure Private DNS mode Automatic is chosen.", "Make sure Private DNS stays set to Automatic.", "Set Private DNS to Automatic."]) {
      expect(clientRuleProblems(text, "w", {prose: true}), text).not.toEqual([]);
    }
    expect(clientRuleProblems("Private DNS mode Automatic", "w")).not.toEqual([]);
    // A warning that names it stays clear.
    expect(clientRuleProblems("Do not set Private DNS to Automatic.", "w", {prose: true})).toEqual([]);
    expect(clientRuleProblems("If Private DNS is Automatic, queries may fall back to plain text.", "w", {prose: true})).toEqual([]);
  });

  it("does not take support or the home page for the fallback and the main address in Persian (P7A1-r2-3)", () => {
    const support = "\u067e\u0634\u062a\u06cc\u0628\u0627\u0646\u06cc \u0648\u06cc\u0646\u062f\u0648\u0632 \u06f1\u06f1 \u0642\u0628\u0644 \u0627\u0632 \u0646\u0633\u062e\u0647 \u0627\u0635\u0644\u06cc";
    const home = "\u067e\u0634\u062a\u06cc\u0628\u0627\u0646 \u0631\u0627 \u0642\u0628\u0644 \u0627\u0632 \u0635\u0641\u062d\u0647 \u0627\u0635\u0644\u06cc \u0628\u0628\u06cc\u0646";
    expect(clientRuleProblems(support, "w", {prose: true})).toEqual([]);
    // The whole word and no address in the sentence: still not a statement about addresses.
    expect(clientRuleProblems(home, "w", {prose: true})).toEqual([]);
    // With an address in the sentence the rule applies, so the real mistake is still refused.
    const wrong = "\u0627\u0628\u062a\u062f\u0627 \u0622\u062f\u0631\u0633 \u067e\u0634\u062a\u06cc\u0628\u0627\u0646 \u0631\u0627 \u0648\u0627\u0631\u062f \u06a9\u0646\u06cc\u062f \u0633\u067e\u0633 \u0622\u062f\u0631\u0633 \u0627\u0635\u0644\u06cc \u0631\u0627";
    expect(clientRuleProblems(wrong, "w", {prose: true})).not.toEqual([]);
  });
});

describe("linkProblems", () => {
  const pages = new Map([["guide/welcome", new Set(["welcome", "start"])]]);
  const info = (links: string[]) => ({headings: [], steps: [], samples: 0, setup: [], figures: [], links, words: 1, notes: 0, warnings: 0, techs: 0, values: [], tables: [], bullets: [], numbered: []});
  const run = (links: string[], set = "guide") => linkProblems("p.mdx", info(links), new Set(["here"]), pages, ROUTES, set);
  it("lets through a heading of the page, a page of the set with a heading of it, and a route of the app", () => {
    expect(run(["#here", "/docs/guide/welcome", "/docs/guide/welcome#start", "/profiles", "/endpoints/abc", "/docs/api"])).toEqual([]);
  });
  it("refuses a heading that is not there, a page that is not listed, a heading of another page that is not there and a route that does not exist", () => {
    expect(run(["#nope"]).join()).toMatch(/names no heading of this page/);
    expect(run(["/docs/guide/missing"]).join()).toMatch(/not in the manifest/);
    expect(run(["/docs/guide/welcome#nope"]).join()).toMatch(/names no heading of that page/);
    expect(run(["/billing"]).join()).toMatch(/not a page of the app/);
  });
  it("refuses a page of the other set, which the other app serves", () => {
    expect(run(["/docs/guide/welcome"], "tech").join()).toMatch(/set, which this app does not serve/);
    expect(run(["/docs/tech/overview"]).join()).toMatch(/set, which this app does not serve/);
  });
});

describe("checkSvg", () => {
  const ok = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1 1"><path d="M0 0"/></svg>';
  it("lets through a drawing with the namespace of the format", () => expect(checkSvg("a.svg", ok)).toEqual([]));
  it("refuses a script, an embedded image, a reference and an address", () => {
    for (const bad of [
      '<svg><script>alert(1)</script></svg>',
      '<svg><image href="a.png"/></svg>',
      '<svg onload="x()"></svg>',
      '<svg><use href="#a"/></svg>',
      '<svg><a href="https://real.org/x"/></svg>',
      "not an svg",
    ]) {
      expect(checkSvg("a.svg", bad), bad).not.toEqual([]);
    }
  });
});

// p7 11.1: the technical set also ships as plain files (internal/release/panel.go), so a person with a terminal and no admin app yet reads the source of
// install and first-login. The commands must sit in fenced blocks, each on its own lines, with no tag or heading escape inside them; a tag stands on a line of its own.
describe("the technical pages read as plain text", () => {
  const TAG = /<\/?(?:Note|Warning|Steps|Tech|Code|Values|Figure|SetupSteps)\b/;
  const ALONE = /^<\/?(?:Note|Warning|Steps)>$/;
  const cases = ["install", "first-login"].flatMap((id) => ["fa", "en"].map((lang) => [lang, id] as const));
  it.each(cases)("%s/%s keeps the commands on lines of their own", (lang, id) => {
    const lines = readFileSync(join(import.meta.dirname, "../../..", "content", lang, "tech", `${id}.mdx`), "utf8").split(/\r?\n/);
    let fenced = false;
    let blocks = 0;
    for (const [index, line] of lines.entries()) {
      const where = `${lang}/${id}:${index + 1}`;
      if (line.startsWith("```")) {
        fenced = !fenced;
        if (fenced) blocks += 1;
        continue;
      }
      if (fenced) {
        expect(TAG.test(line) || line.includes("\\{#"), `${where}: a tag or a heading escape inside a command block`).toBe(false);
      } else {
        // A tag shares its line with nothing, and a command never starts a line of prose.
        if (TAG.test(line) && !line.startsWith("<Figure")) expect(ALONE.test(line.trim()), `${where}: a tag with text on its line`).toBe(true);
        expect(/^\s*sudo\s/.test(line), `${where}: a command outside a fenced block`).toBe(false);
      }
    }
    expect(fenced, `${lang}/${id}: a fenced block is never closed`).toBe(false);
    expect(blocks, `${lang}/${id}: no command block`).toBeGreaterThan(0);
  });
});

describe("the content of the repository", () => {
  it("follows every rule, in both languages", () => {
    const {problems, pages} = checkDocs();
    expect(pages).toBeGreaterThan(0);
    expect(problems).toEqual([]);
  });
});

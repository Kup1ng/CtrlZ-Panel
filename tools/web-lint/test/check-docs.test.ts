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
const check = (source: string) => checkSource(source, {file: "p.mdx", routes: ROUTES, images: IMAGES, licences: LICENCES});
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

describe("linkProblems", () => {
  const pages = new Map([["guide/welcome", new Set(["welcome", "start"])]]);
  const info = (links: string[]) => ({headings: [], steps: [], samples: 0, setup: [], figures: [], links, words: 1});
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

describe("the content of the repository", () => {
  it("follows every rule, in both languages", () => {
    const {problems, pages} = checkDocs();
    expect(pages).toBeGreaterThan(0);
    expect(problems).toEqual([]);
  });
});

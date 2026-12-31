import {readFileSync} from "node:fs";
import {fileURLToPath} from "node:url";
import vm from "node:vm";

import {describe, expect, it} from "vitest";

// The claim link page (D82, spec p3 7.5 and test 20). Its one script runs here against a small stand-in for the document, so a script error that
// leaves a button dead, or a wrong ticket on a second press, fails before anyone opens a link. The Content-Security-Policy hash of the same
// script is held by internal/lint/claimpage_test.go.
const page = readFileSync(fileURLToPath(new URL("../../../../deploy/compose/caddy/claim/index.html", import.meta.url)), "utf8");
const script = /<script>([\s\S]*?)<\/script>/.exec(page)![1]!;
const LINK = "abcdefghijklmnopqrstuvwxyz".slice(0, 20) + "234567";

type Answer = {ok?: boolean; status?: number; body: unknown};

class Element {
  hidden = false;
  disabled = false;
  textContent = "";
  className = "";
  children: Element[] = [];
  listeners = new Map<string, () => void>();
  constructor(readonly id = "") {}
  addEventListener(name: string, fn: () => void) {
    this.listeners.set(name, fn);
  }
  appendChild(child: Element) {
    this.children.push(child);
    this.textContent += child.textContent;
    return child;
  }
}

function load(opts: {language: string; answers: Answer[]}) {
  const elements = new Map<string, Element>();
  const calls: {url: string; body: Record<string, unknown>}[] = [];
  const timers: (() => void)[] = [];
  const document = {
    documentElement: {lang: "", dir: ""},
    getElementById(id: string) {
      if (!elements.has(id)) elements.set(id, new Element(id));
      return elements.get(id)!;
    },
    createTextNode: (text: string) => Object.assign(new Element(), {textContent: text}),
    createElement: () => new Element(),
  };
  const sandbox = {
    document,
    navigator: {languages: [opts.language], language: opts.language},
    location: {pathname: `/c/${LINK}`},
    window: {setTimeout: (fn: () => void) => timers.push(fn)},
    fetch: (url: string, init: {body: string}) => {
      calls.push({url, body: JSON.parse(init.body)});
      const answer = opts.answers.shift();
      if (!answer) return Promise.reject(new Error("no answer left"));
      const text = JSON.stringify(answer.body);
      return Promise.resolve({ok: answer.ok ?? true, status: answer.status ?? 200, text: () => Promise.resolve(text)});
    },
    JSON,
    String,
  };
  vm.runInNewContext(script, sandbox);
  const el = (id: string) => elements.get(id) ?? document.getElementById(id);
  const press = async (id: string) => {
    el(id).listeners.get("click")!();
    for (let i = 0; i < 5; i++) await Promise.resolve();
  };
  /** The 2-second wait of the Connect button ends. */
  const wait = () => timers.splice(0).forEach((fn) => fn());
  return {document, calls, el, press, wait};
}

const first = (ticket: string) => ({body: {account_code: "AB12-CD34", address: "203.0.113.7", ticket}});

describe("the claim link page script (spec test 20)", () => {
  it("makes no request on load, picks the language from the first browser language, and offers Continue", () => {
    const fa = load({language: "fa-IR", answers: []});
    expect(fa.calls).toHaveLength(0);
    expect(fa.document.documentElement.dir).toBe("rtl");
    expect(fa.el("s-start").hidden).toBe(false);
    expect(fa.el("s-confirm").hidden).toBe(true);
    const en = load({language: "en-US", answers: []});
    expect(en.document.documentElement.dir).toBe("ltr");
    expect(en.document.documentElement.lang).toBe("en");
  });

  it("Continue and then Connect send the two presses and show the result", async () => {
    const p = load({language: "en", answers: [first("t1"), {body: {outcome: "linked", address: "203.0.113.7", legacy: ["185.126.7.101"]}}]});
    await p.press("b-continue");
    expect(p.calls[0]!.body).toEqual({link: LINK});
    expect(p.el("s-confirm").hidden).toBe(false);
    expect(p.el("code").textContent).toBe("AB12-CD34");
    expect(p.el("b-connect").disabled, "Connect waits, so a confirm is never sent sooner than the server accepts").toBe(true);
    p.wait();
    await p.press("b-connect");
    expect(p.calls[1]!.body).toEqual({link: LINK, confirm: true, ticket: "t1"});
    expect(p.el("s-done").hidden).toBe(false);
    expect(p.el("t-done").textContent).toContain("203.0.113.7");
  });

  it("a confirm answered as a first press (an old ticket) shows the code again and sends the new ticket on the next press (W-r1-3)", async () => {
    const p = load({language: "en", answers: [first("old"), first("fresh"), {body: {outcome: "already_linked", address: "203.0.113.7"}}]});
    await p.press("b-continue");
    p.wait();
    await p.press("b-connect");
    expect(p.el("t-error").hidden, "no error for an answer the page can use").toBe(true);
    expect(p.el("s-confirm").hidden).toBe(false);
    expect(p.el("b-connect").disabled, "the 2-second wait starts again").toBe(true);
    p.wait();
    expect(p.el("b-connect").disabled).toBe(false);
    await p.press("b-connect");
    expect(p.calls[2]!.body).toEqual({link: LINK, confirm: true, ticket: "fresh"});
    expect(p.el("s-done").hidden).toBe(false);
  });

  it("a refused answer shows its reason and leaves Connect usable", async () => {
    const p = load({language: "en", answers: [first("t1"), {ok: false, status: 409, body: {code: "ip_locked"}}]});
    await p.press("b-continue");
    p.wait();
    await p.press("b-connect");
    expect(p.el("t-error").hidden).toBe(false);
    expect(p.el("t-error").textContent).toContain("locked profile");
    expect(p.el("b-connect").disabled).toBe(false);
  });
});

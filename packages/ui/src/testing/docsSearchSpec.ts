import type {BrowserContext, Locator, Page} from "@playwright/test";

import {expectAccessible} from "./axe.ts";
import {LIVE_ANNOUNCER} from "./axeLogic.ts";
import {expect, test} from "./guard.ts";

// The states and the keyboard of the documentation search box (p7 11.4, T-456), shared by the panel and the admin app, which mount the same box
// over their own set. Written, not run here (D69): the web job on GitHub runs it.

// What the index file holds and no code does. The index of a set is a lazy chunk of the build, and a production build names a chunk by a hash of its
// own bytes, so the file name search-<set>-<locale>-<hash>.json of scripts/index.mjs is gone by then. The chunk is told apart by its content
// instead: the quoted member name of the serialised index, which MiniSearch's own code names without quotes, and which is in no other chunk of the
// page (the options and the client code name the members of a hit, never this one). `\"` is the form inside a JSON.parse string.
const INDEX_DATA = /\\?"serializationVersion\\?"/;

export type IndexChunk = {
  /** The address of every request for the index chunk so far, whatever became of it. */
  readonly asked: readonly string[];
  /** From now on a request for the chunk fails like a lost connection. */
  fail(): void;
  /** From now on a request for the chunk waits until `release`. */
  hold(): void;
  /** Lets the held requests go, and every later one. */
  release(): void;
  /** From now on a request for the chunk is answered. */
  pass(): void;
};

/** Takes charge of the index chunk of a page, before the page is opened. It passes the chunk until a test says otherwise. */
export async function controlIndexChunk(page: Page): Promise<IndexChunk> {
  const asked: string[] = [];
  let mode: "pass" | "fail" | "hold" = "pass";
  let gate: Promise<void> = Promise.resolve();
  let open: () => void = () => {};
  await page.route("**/_next/static/chunks/**", async (route) => {
    const request = route.request();
    if (request.method() !== "GET" || !new URL(request.url()).pathname.endsWith(".js")) return route.fallback();
    const response = await route.fetch();
    if (!INDEX_DATA.test((await response.body()).toString("utf8"))) return route.fulfill({response});
    asked.push(request.url());
    if (mode === "fail") return route.abort("failed");
    if (mode === "hold") await gate;
    return route.fulfill({response});
  });
  const release = () => {
    mode = "pass";
    open();
  };
  return {
    asked,
    fail: () => {
      mode = "fail";
    },
    hold: () => {
      mode = "hold";
      gate = new Promise<void>((resolve) => {
        open = resolve;
      });
    },
    release,
    pass: release,
  };
}

type Words = {
  search: {label: string; idle: string; loading: string; failed: string; retry: string};
};

type Options = {
  /** The name of the describe block, so the two apps can be told apart in a report. */
  suite: string;
  langs: readonly {lang: "fa" | "en"; dir: string}[];
  messages: {fa: Words; en: Words};
  /** Signs the visitor in the way the app's other specs do. */
  open: (context: BrowserContext, baseURL: string | undefined) => Promise<unknown>;
  /** The page the box is on, without the language. */
  path: string;
  /** A word that has at least one hit, in each language. */
  word: {fa: string; en: string};
  /**
   * A word that is in many sections of the set, in each language: at least three hits, and at most the twenty a box shows. The keyboard case needs
   * more than one hit to tell ArrowDown from a key that does nothing, and a third to tell a stop at the end from a step past it.
   */
  many: {fa: string; en: string};
};

const box = (page: Page, label: string) => page.getByRole("searchbox", {name: label});
const results = (page: Page) => page.locator("[data-docs-results]");
const options = (page: Page) => results(page).getByRole("option");
const inBox = (page: Page) => page.locator("[data-docs-search]");

/** The option that the box names as active, by the id in aria-activedescendant. */
async function activeOption(page: Page, search: Locator): Promise<Locator> {
  const id = await search.getAttribute("aria-activedescendant");
  expect(id, "the box names the active result").toBeTruthy();
  return page.locator(`[id="${id}"]`);
}

export function declareDocsSearchStates({suite, langs, messages, open, path, word, many}: Options): void {
  for (const {lang, dir} of langs) {
    const docs = messages[lang];
    test.describe(`${suite}, ${lang} (${dir})`, () => {
      test.use({viewport: {width: 1280, height: 900}});

      // Mutation caught: `asked && status === "idle"` or the text dropped, so a box nobody has typed in is a bare field again.
      test("idle: says what to do while nothing is asked, and again once the box is cleared", async ({page, context, baseURL}) => {
        await open(context, baseURL);
        await page.goto(`/${lang}${path}`);
        const search = box(page, docs.search.label);
        const idle = inBox(page).getByText(docs.search.idle);
        await expect(idle).toBeVisible();
        await search.fill(word[lang]);
        await expect(idle).toHaveCount(0);
        await search.clear();
        await expect(idle).toBeVisible();
      });

      // Mutation caught: the `role="alert"` block hidden, the Retry button not calling ensureLoaded, or a failed load left as "loading" for ever.
      test("failed: says so with Retry, and Retry finds the result once the chunk is answered", async ({page, context, baseURL, guard}) => {
        // The browser logs a failed request and the router a failed chunk, on purpose here.
        guard.allowConsole(/Failed to load resource|ChunkLoadError|Failed to load chunk/);
        const chunk = await controlIndexChunk(page);
        chunk.fail();
        await open(context, baseURL);
        await page.goto(`/${lang}${path}`);
        const search = box(page, docs.search.label);
        await search.focus();
        // At least one: Turbopack's runtime asks a failed script chunk once more, 200 to 600 ms later, before the import rejects (D2R3-2).
        await expect.poll(() => chunk.asked.length).toBeGreaterThanOrEqual(1);
        await search.fill(word[lang]);
        const alert = inBox(page).getByRole("alert").filter({hasText: docs.search.failed});
        await expect(alert).toBeVisible();
        await expect(results(page)).toHaveCount(0);
        // Counted once the alert is up, so the bundler's own second request is in it and only the request Retry makes can raise it.
        const before = chunk.asked.length;
        chunk.pass();
        await alert.getByRole("button", {name: docs.search.retry}).click();
        await expect.poll(() => chunk.asked.length, {message: "Retry asks for the chunk again"}).toBeGreaterThan(before);
        await expect(options(page).first()).toBeVisible();
        await expect(alert).toHaveCount(0);
      });

      // Mutation caught: the `asked && status === "loading"` line removed, so a slow index shows nothing at all.
      test("loading: says so while the chunk is on its way, and the result comes when it arrives", async ({page, context, baseURL}) => {
        const chunk = await controlIndexChunk(page);
        chunk.hold();
        await open(context, baseURL);
        await page.goto(`/${lang}${path}`);
        const search = box(page, docs.search.label);
        await search.focus();
        await search.fill(word[lang]);
        const loading = inBox(page).getByText(docs.search.loading);
        await expect(loading).toBeVisible();
        await expect(results(page)).toHaveCount(0);
        chunk.release();
        await expect(options(page).first()).toBeVisible();
        await expect(loading).toHaveCount(0);
      });

      // Mutation caught: a list of plain links with no listbox, no option role, no aria-activedescendant or an Enter that does nothing; an
      // ArrowDown or an ArrowUp that does nothing, moves the wrong way or runs past an end (every step is asserted over a word with many hits, so
      // a key that is a no-op cannot pass as a stop); more than one result active at a time. The keys are the vertical ones, so the case is the
      // same in rtl. The box is a `searchbox` with aria-activedescendant, which is also what the palette of the shell is (shell.spec pins it).
      test("keyboard: ArrowDown and ArrowUp move the active result and stop at the ends, Enter opens it at its heading, Escape clears the box and keeps the focus", async ({page, context, baseURL}) => {
        await open(context, baseURL);
        await page.goto(`/${lang}${path}`);
        const search = box(page, docs.search.label);
        await search.focus();
        await search.fill(many[lang]);
        const list = results(page);
        await expect(list).toHaveAttribute("role", "listbox");
        await expect(search).toHaveAttribute("aria-controls", (await list.getAttribute("id"))!);
        await expect(search).toHaveAttribute("aria-autocomplete", "list");
        const all = options(page);
        await expect(all.first()).toBeVisible();
        const count = await all.count();
        expect(count, "the word has hits enough to tell a key that moves from one that does nothing").toBeGreaterThanOrEqual(3);
        // The best hit is active as soon as there are hits, the way the palette of the shell starts on its first item.
        await expect(all.first()).toHaveAttribute("aria-selected", "true");
        expect(await (await activeOption(page, search)).getAttribute("href")).toBe(await all.first().getAttribute("href"));

        // The one active result and the id the box names are the same, at every step.
        const expectActive = async (index: number, why: string) => {
          const option = all.nth(index);
          await expect(option, why).toHaveAttribute("aria-selected", "true");
          expect(await (await activeOption(page, search)).getAttribute("href"), `${why}: aria-activedescendant`).toBe(await option.getAttribute("href"));
          expect(await results(page).locator('[aria-selected="true"]').count(), `${why}: exactly one result is active`).toBe(1);
          // The box keeps the focus the whole time: the results are named, not entered.
          await expect(search).toBeFocused();
        };
        // Down, one result at a time, to the last.
        for (let i = 1; i < count; i++) {
          await page.keyboard.press("ArrowDown");
          await expectActive(i, `ArrowDown to result ${i + 1} of ${count}`);
        }
        await page.keyboard.press("ArrowDown");
        await expectActive(count - 1, "ArrowDown stops at the last result");
        // Up one from the last, then to the top, and one more.
        await page.keyboard.press("ArrowUp");
        await expectActive(count - 2, "ArrowUp from the last result");
        for (let i = count - 3; i >= 0; i--) {
          await page.keyboard.press("ArrowUp");
          await expectActive(i, `ArrowUp to result ${i + 1} of ${count}`);
        }
        await page.keyboard.press("ArrowUp");
        await expectActive(0, "ArrowUp stops at the first result");

        // Escape: the box is cleared and keeps the focus, and the results go.
        await page.keyboard.press("ArrowDown");
        await page.keyboard.press("Escape");
        await expect(search).toHaveValue("");
        await expect(search).toBeFocused();
        await expect(list).toHaveCount(0);
        await expect(search).not.toHaveAttribute("aria-activedescendant", /.+/);

        // Enter opens the active one, at the heading that holds the word. The target is the first result after the best one that is a page of the
        // set: an entry of the API reference opens another page, which has its own way of scrolling to its anchor and is not this case.
        await search.fill(many[lang]);
        await expect(all.first()).toBeVisible();
        const hrefs = await all.evaluateAll((els) => els.map((el) => el.getAttribute("href") ?? ""));
        const step = hrefs.findIndex((h, i) => i >= 1 && !h.includes("/docs/api#"));
        expect(step, "a second result that is a page of the set").toBeGreaterThan(0);
        for (let i = 0; i < step; i++) await page.keyboard.press("ArrowDown");
        const href = hrefs[step]!;
        await expectActive(step, "the result that Enter will open");
        await page.keyboard.press("Enter");
        await expect(page).toHaveURL((url) => url.pathname + url.hash === href || url.href.endsWith(href));
        const anchor = href.split("#")[1];
        if (anchor) await expect(page.locator(`[id="${anchor}"]`)).toBeInViewport();
        else await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
      });

      // Mutation caught: an option nested in something focusable, a listbox without options, a name that is missing: axe sees the list open.
      test("accessible: no serious or critical axe violation with the results open", async ({page, context, baseURL}) => {
        await open(context, baseURL);
        await page.goto(`/${lang}${path}`);
        const search = box(page, docs.search.label);
        await search.focus();
        await search.fill(word[lang]);
        await expect(options(page).first()).toBeVisible();
        await expectAccessible(page, {screen: "docs-search-results", libraryDefects: [LIVE_ANNOUNCER]});
      });
    });
  }
}

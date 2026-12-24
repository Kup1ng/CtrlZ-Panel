import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enShell from "../../../packages/i18n/messages/en/shell.json";
import faShell from "../../../packages/i18n/messages/fa/shell.json";

import {callsTo} from "./endpoint-screens-support.ts";
import {digits} from "./profiles-list-support.ts";
import {LANGS, PROFILE, openProfiles, profilePath, screen, text, type Lang} from "./profiles-support.ts";

// The branded block page (P4b 13.2, 14.2, T-206 to T-209, T-459), in mock mode: Branded opens the page's fields under Block Response, with
// the notice about HTTPS, the preview and the root certificate; the inbox of unblock requests; the certificate guide. Both languages,
// at the three widths. The API itself is tested in Go (internal/api/flow_blockpage_test.go).

test.use({viewport: {width: 1280, height: 900}});

const rules = (lang: Lang, path: string, values: Record<string, string | number> = {}) => text(lang, "rules", path, values);

for (const {lang, dir} of LANGS) {
  test.describe(`${lang} (${dir})`, () => {
    test("Branded opens the page fields, the notice, the preview and the root certificate, and Save keeps the page", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL, {rules: 50});
      await page.goto(profilePath(lang, PROFILE.home, "options"));
      const row = page.locator('[data-option="block_response"]');
      await expect(row).toBeVisible();
      await expect(row.getByTestId("block-page-section")).toHaveCount(0);

      await row.locator(".select__trigger").click();
      await page.getByRole("option", {name: rules(lang, "options.blockResponse.mode.branded")}).click();
      const section = row.getByTestId("block-page-section");
      await expect(section).toBeVisible();
      await expect(section.getByTestId("block-page-notice")).toContainText(rules(lang, "options.blockPage.notice.title"));
      await expect(section.getByTestId("block-page-preview")).toBeVisible();
      // The certificate is a section of its own below the options, which Branded opens (p4b-proxy 6.5).
      const root = page.getByTestId("block-root");
      await expect(section.getByTestId("block-root")).toHaveCount(0);
      await expect(root.getByTestId("block-root-warning")).toContainText(rules(lang, "options.blockRoot.warn"));
      // The three downloads are links of the panel's own API, and the guide link is a page of the panel.
      for (const f of ["crt", "pem", "mobileconfig"]) await expect(root.getByTestId(`block-root-${f}`)).toHaveAttribute("href", `/api/v1/block-page/certificate/${f}`);
      await expect(root.getByTestId("block-root-guide")).toHaveAttribute("href", new RegExp(`/${lang}/docs/certificate$`));
      await expect(root.getByTestId("block-root-fingerprint")).toHaveText(/^([0-9A-F]{2}:){31}[0-9A-F]{2}$/);

      // The preview follows the fields, and Unblock Reporting adds its action.
      await section.getByRole("textbox", {name: new RegExp(rules(lang, "options.blockPage.fields.title"))}).fill("Blocked here");
      await expect(section.getByTestId("preview-title")).toHaveText("Blocked here");
      await section.getByRole("textbox", {name: new RegExp(rules(lang, "options.blockPage.fields.message"))}).fill("Ask the office.");
      await expect(section.getByTestId("preview-message")).toHaveText("Ask the office.");
      await expect(section.getByTestId("preview-action")).toHaveCount(0);
      await section.getByRole("button", {name: new RegExp(rules(lang, "options.blockPage.unblock.label"))}).click();
      await page.getByRole("option", {name: rules(lang, "options.blockPage.unblock.default"), exact: true}).click();
      await expect(section.getByTestId("preview-action")).toContainText(rules(lang, "options.blockPage.preview.form"));

      // Nothing is stored before Save, and Save stores the whole page.
      expect(mock.screens.blockPages.get(PROFILE.home)).toEqual({unblock_mode: "none"});
      await section.locator('button[type="submit"]').click();
      await expect(section.getByTestId("block-page-saved")).toHaveText(rules(lang, "options.blockPage.saved"));
      expect(mock.screens.blockPages.get(PROFILE.home)).toMatchObject({title: "Blocked here", message: "Ask the office.", unblock_mode: "default"});
    });

    test("Custom wants an https link and says so under the field, before anything is sent", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL, {rules: 50});
      mock.screens.options.set(PROFILE.home, {...mock.screens.options.get(PROFILE.home)!, block_response: {mode: "branded"}});
      await page.goto(profilePath(lang, PROFILE.home, "options"));
      const section = page.getByTestId("block-page-section");
      await section.getByRole("button", {name: new RegExp(rules(lang, "options.blockPage.unblock.label"))}).click();
      await page.getByRole("option", {name: rules(lang, "options.blockPage.unblock.custom"), exact: true}).click();
      const url = section.getByRole("textbox", {name: new RegExp(rules(lang, "options.blockPage.unblock.url"))});
      await section.locator('button[type="submit"]').click();
      await expect(section).toContainText(rules(lang, "options.blockPage.problems.url_required"));
      await url.fill("http://help.example.net/");
      await section.locator('button[type="submit"]').click();
      await expect(section).toContainText(rules(lang, "options.blockPage.problems.url_https"));
      expect(mock.screens.blockPages.get(PROFILE.home)).toBeUndefined();
      await url.fill("https://help.example.net/unblock");
      await section.locator('button[type="submit"]').click();
      await expect(section.getByTestId("block-page-saved")).toHaveText(rules(lang, "options.blockPage.saved"));
      expect(mock.screens.blockPages.get(PROFILE.home)).toMatchObject({unblock_mode: "custom", unblock_url: "https://help.example.net/unblock"});
    });

    test("a root certificate that is not made yet says so, and the page looks again by itself", async ({page, context, baseURL, guard}) => {
      // The route answers 409 not_ready until the certificate is made, and the browser writes each such answer to the console.
      guard.allowConsole(/status of 409/);
      const mock = await openProfiles(context, baseURL, {rules: 50});
      mock.screens.options.set(PROFILE.home, {...mock.screens.options.get(PROFILE.home)!, block_response: {mode: "branded"}});
      mock.screens.rootReady = false;
      await page.goto(profilePath(lang, PROFILE.home, "options"));
      const root = page.getByTestId("block-root");
      await expect(root.getByTestId("block-root-preparing")).toContainText(rules(lang, "options.blockRoot.preparing"));
      await expect(root.getByTestId("block-root-crt")).toHaveCount(0);
      mock.screens.rootReady = true;
      await expect(root.getByTestId("block-root-crt")).toBeVisible({timeout: 20_000});
    });

    // Mutants: the section lives in the Branded fields only; a visit to the options asks for the root; opening it does not ask for a missing
    // one, or asks again at each look.
    test("p4b 6.5: the certificate is offered without Branded, closed, with its reason, and opening it asks for a missing one once", async ({page, context, baseURL, guard}) => {
      guard.allowConsole(/status of 409/);
      const mock = await openProfiles(context, baseURL, {rules: 50});
      mock.screens.rootReady = false;
      await page.goto(profilePath(lang, PROFILE.home, "options"));
      const root = page.getByTestId("block-root");
      await expect(root.getByTestId("block-root-reason")).toHaveText(rules(lang, "options.blockRoot.reason"));
      await expect(page.getByTestId("block-page-section")).toHaveCount(0);
      expect(callsTo(mock.calls, "GET", "/block-page/certificate")).toHaveLength(0);

      await root.getByRole("button", {name: rules(lang, "options.blockRoot.title")}).click();
      await expect(root.getByTestId("block-root-without")).toContainText(rules(lang, "options.blockRoot.without"));
      await expect(root.getByRole("link", {name: rules(lang, "options.blockRoot.visitor")})).toHaveAttribute("href", new RegExp(`/${lang}/docs/guide/locations-and-redirect#what-a-visitor-sees$`));
      await expect.poll(() => callsTo(mock.calls, "POST", "/block-page/certificate").length).toBe(1);
      // The page looks again by itself, and asks for the root only the once.
      await expect.poll(() => callsTo(mock.calls, "GET", "/block-page/certificate").length, {timeout: 25_000}).toBeGreaterThanOrEqual(3);
      expect(callsTo(mock.calls, "POST", "/block-page/certificate")).toHaveLength(1);
      mock.screens.rootReady = true;
      await expect(root.getByTestId("block-root-crt")).toBeVisible({timeout: 20_000});
    });

    test("the unblock inbox lists the open requests, Allow handles one, Dismiss puts one away", async ({page, context, baseURL}) => {
      const mock = await openProfiles(context, baseURL, {rules: 50});
      await page.goto(`/${lang}/unblock-requests`);
      await expect(screen(page, "unblock-requests")).toBeVisible();
      const list = page.getByRole("list", {name: rules(lang, "unblock.title")});
      await expect(list.getByRole("listitem")).toHaveCount(2);
      await expect(list).toContainText("news.example");
      await expect(list).toContainText("video.example");
      await expect(list).not.toContainText("shop.example");

      await page.getByRole("button", {name: `${rules(lang, "unblock.allow")}: news.example`}).click();
      await expect(list.getByRole("listitem")).toHaveCount(1);
      expect(mock.screens.unblock.find((r) => r.qname === "news.example")?.status).toBe("handled");

      await page.getByRole("button", {name: `${rules(lang, "unblock.dismiss")}: video.example`}).click();
      await expect(page.getByText(rules(lang, "unblock.empty.open.title"))).toBeVisible();
      await page.getByTestId("unblock-filter-handled").click();
      await expect(list).toContainText("news.example");
    });

    test("the sidebar counts the new requests, and the certificate guide has the six systems, each with how to remove it and who ignores it", async ({page, context, baseURL}) => {
      await openProfiles(context, baseURL, {rules: 50});
      await page.goto(`/${lang}/docs/certificate`);
      // One request of the fixture is new.
      const row = page.locator("aside.sidebar").getByRole("row", {name: (lang === "fa" ? faShell : enShell).nav.unblock});
      await expect(row.locator(".sidebar__menu-chip")).toHaveText(digits(lang, 1));
      await expect(screen(page, "cert-guide")).toBeVisible();
      for (const id of ["windows", "android", "ios", "macos", "linux", "firefox"]) {
        await page.getByTestId(`cert-guide-tab-${id}`).click();
        await expect(page.getByTestId(`cert-guide-panel-${id}`).getByTestId(`cert-guide-ignore-${id}`)).toHaveText(rules(lang, `certGuide.os.${id}.ignore`));
        await expect(page.getByTestId(`cert-guide-panel-${id}`).getByRole("listitem").first()).toBeVisible();
      }
      // No address leaves the origin: every link of the guide is a path of the panel.
      const hrefs = await page.locator("main a[href]").evaluateAll((els) => els.map((e) => e.getAttribute("href") ?? ""));
      for (const h of hrefs) expect(h, h).toMatch(/^\//);
    });
  });
}

// WEB-1. A name that starts like a site the owner trusts and ends under another. Without a hyphen it has no place where a browser would break it
// by itself. The first is too long for a row, the second is not.
const LONG_LOOKALIKE = "www.khanacademy.org.math.lessons.grade7.chapter3.fractions.unit2.exercises.worksheet.answers.blockedsite.example";
const LOOKALIKE = "www.khanacademy.org.mathlessons.blockedsite.example";

/** True when the element is on the screen and no box above it that clips or scrolls cuts it at either side. */
const uncut = (el: Element) => {
  const r = el.getBoundingClientRect();
  if (r.width === 0 || r.left < -0.5 || r.right > window.innerWidth + 0.5) return false;
  for (let p: Element | null = el; p; p = p.parentElement) {
    if (getComputedStyle(p).overflowX === "visible") continue;
    const box = p.getBoundingClientRect();
    if (r.left < box.left - 0.5 || r.right > box.right + 0.5) return false;
  }
  return true;
};

for (const {lang, dir} of LANGS) {
  test.describe(`${lang} (${dir}): the end of a requested name`, () => {
    for (const width of [360, 768, 1280]) {
      // Catches: `truncate` back on the row's title or on the name, a name that overflows its row, and Allow of a long name on one press.
      test(`is on the screen at ${width}px, and a long name is allowed only after it is shown whole`, async ({page, context, baseURL}) => {
        await page.setViewportSize({width, height: 900});
        const mock = await openProfiles(context, baseURL, {rules: 50});
        const renamed: Record<string, string> = {"news.example": LONG_LOOKALIKE, "video.example": LOOKALIKE};
        mock.screens.unblock = mock.screens.unblock.map((r) => ({...r, qname: renamed[r.qname] ?? r.qname}));
        await page.goto(`/${lang}/unblock-requests`);
        const list = page.getByRole("list", {name: rules(lang, "unblock.title")});

        const ends = list.locator("[data-name-end]");
        await expect(ends).toHaveCount(2);
        for (const end of await ends.all()) {
          await expect(end).toHaveText("blockedsite.example");
          await expect(end).toHaveCSS("direction", "ltr");
          expect(await end.evaluate(uncut)).toBe(true);
        }

        // The long one has lost its start and not its end; the whole of it is the name of the press, and the press shows it.
        const more = list.getByRole("button", {name: `${rules(lang, "unblock.wholeName")}: ${LONG_LOOKALIKE}`});
        await expect(more).toHaveAttribute("aria-expanded", "false");
        await expect(more).not.toContainText("khanacademy");
        await more.click();
        const less = list.getByRole("button", {name: `${rules(lang, "unblock.shortenName")}: ${LONG_LOOKALIKE}`});
        await expect(less).toHaveAttribute("aria-expanded", "true");
        await expect(less).toContainText(LONG_LOOKALIKE);
        expect(await less.locator("[data-name-end]").evaluate(uncut)).toBe(true);

        // Allow asks first, with the whole name, and nothing is allowed until the answer.
        const status = () => mock.screens.unblock.find((r) => r.qname === LONG_LOOKALIKE)?.status;
        const before = status();
        await page.getByRole("button", {name: `${rules(lang, "unblock.allow")}: ${LONG_LOOKALIKE}`}).click();
        const confirm = page.getByRole("alertdialog");
        await expect(confirm).toContainText(LONG_LOOKALIKE);
        expect(await confirm.locator("[data-name-end]").evaluate(uncut)).toBe(true);
        expect(status()).toBe(before);
        await confirm.getByRole("button", {name: rules(lang, "unblock.allow"), exact: true}).click();
        await expect.poll(status).toBe("handled");
      });
    }
  });
}

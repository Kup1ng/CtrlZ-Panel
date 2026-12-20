import {expectAccessible} from "@ctrlz/ui/testing/axe.ts";
import {LIVE_ANNOUNCER} from "@ctrlz/ui/testing/axeLogic.ts";
import {readFileSync} from "node:fs";
import path from "node:path";

import {expect, test} from "@ctrlz/ui/testing/guard.ts";
import {expectMatrixPage} from "@ctrlz/ui/testing/matrixAssert.ts";

import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import enShell from "../../../packages/i18n/messages/en/shell.json";
import faShell from "../../../packages/i18n/messages/fa/shell.json";
import {openProfiles} from "./profiles-support.ts";

// The guide of the panel (p7 11, X5): the fixture page and the index render in the project's language, direction and theme, have no sideways
// scroll at 375, carry dark text on the accent and have no serious or critical axe violation (13.1). A2 adds the real pages to the same list.

const PAGES = [
  {name: "docs-index", path: "/docs"},
  {name: "docs-guide-welcome", path: "/docs/guide/welcome"},
  // The pages of 11.1 that carry the new links to the Free DNS page, one platform page with its steps, and a page with tables.
  {name: "docs-guide-quick-start", path: "/docs/guide/quick-start"},
  {name: "docs-guide-free-dns", path: "/docs/guide/free-dns"},
  {name: "docs-guide-protocols", path: "/docs/guide/protocols"},
  {name: "docs-guide-choose-a-setup", path: "/docs/guide/choose-a-setup"},
  {name: "docs-guide-windows", path: "/docs/guide/windows"},
  {name: "docs-guide-router", path: "/docs/guide/router"},
  {name: "docs-guide-plain-dns-identity", path: "/docs/guide/plain-dns-identity"},
];

// Every other page of the guide in the manifest (T-452: every page passes axe in both languages and themes, 11.6), so a page added later is covered
// with no edit here. The twelve projects run the pages above. These pages, about forty, run in the four desktop projects (both languages and both
// themes) and in the two light phone projects, where a long line of code or a wide table overflows first.
const MANIFEST = JSON.parse(readFileSync(path.resolve(__dirname, "../../../content/manifest.json"), "utf8")) as {id: string; set: string; platform?: string}[];
const NAMED = new Set(PAGES.map((p) => p.path));
const REST = MANIFEST.filter((entry) => entry.set === "guide" && !NAMED.has(`/docs/guide/${entry.id}`)).map((entry) => ({name: `docs-guide-${entry.id}`, path: `/docs/guide/${entry.id}`, spread: true}));

for (const page_ of [...PAGES.map((p) => ({...p, spread: false})), ...REST]) {
  test(`${page_.name}: language, direction, theme, no overflow, accessible`, async ({page, context, baseURL, matrix}) => {
    expect(matrix, "this spec runs only in the 12 matrix projects").not.toBeNull();
    test.skip(page_.spread && !(matrix!.width === 1280 || (matrix!.width === 375 && matrix!.theme === "light")), "the other pages run in six of the twelve projects");
    await openProfiles(context, baseURL, {theme: matrix!.theme});
    const response = await page.goto(`/${matrix!.lang}${page_.path}`);
    await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
    await expectMatrixPage({page, context, response, baseURL, matrix: matrix!});
    await expectAccessible(page, {screen: `panel-${page_.name}`, libraryDefects: [LIVE_ANNOUNCER]});
  });
}

test("a page that is not in the manifest is the Not found screen, in the language of the path", async ({page, context, baseURL, matrix}) => {
  expect(matrix).not.toBeNull();
  await openProfiles(context, baseURL, {theme: matrix!.theme});
  await page.goto(`/${matrix!.lang}/docs/guide/no-such-page`);
  // The screen, not the status of the first answer: a page of the shell is served as 200, because the session gate draws a skeleton on the server,
  // so the server render never reads the page and its notFound() is seen after hydration (spec 8.7: the page appears after client recovery).
  // The screen is the contract of p7 11.1, and it is the same screen as an unknown path (shell.spec).
  const shell = matrix!.lang === "fa" ? faShell : enShell;
  await expect(page.locator(".empty-state__title")).toHaveText(shell.notFound.title);
  // The shell is on the screen: the sidebar from 768 up, and at 375 the sidebar is hidden and the menu button that opens it is shown (shell.spec).
  if (matrix!.width >= 768) await expect(page.locator("aside.sidebar")).toBeVisible();
  else {
    await expect(page.locator("aside.sidebar")).toBeHidden();
    await expect(page.getByRole("button", {name: shell.sidebar.openMenu})).toBeVisible();
  }
  await expect(page.getByRole("link", {name: shell.notFound.home})).toBeVisible();
  await expect(page.locator("html")).toHaveAttribute("lang", matrix!.lang);
  await expect(page.getByRole("navigation", {name: (matrix!.lang === "fa" ? faDocs : enDocs).nav.onThisPage})).toHaveCount(0);
});

test("the guide page shows the heading anchors and a contents block that links to them", async ({page, context, baseURL, matrix}) => {
  expect(matrix).not.toBeNull();
  const t = (matrix!.lang === "fa" ? faDocs : enDocs).nav.onThisPage;
  await openProfiles(context, baseURL, {theme: matrix!.theme});
  await page.goto(`/${matrix!.lang}/docs/guide/welcome`);
  const contents = page.getByRole("navigation", {name: t});
  await expect(contents).toBeVisible();
  const first = contents.getByRole("link").first();
  const href = await first.getAttribute("href");
  expect(href).toMatch(/^#[a-z0-9-]+$/);
  await expect(page.locator(href!)).toBeAttached();
});

// T-455: the guide page of a platform draws the steps of the wizard's own file for that platform, so the two cannot say different things. One list
// per version of the file, with the number of steps the file has once the verification step (which belongs to the wizard) is left out.
type WizardFile = {versions: {id: string; steps: {verify?: boolean}[]}[]};
const PLATFORM_PAGES = MANIFEST.filter((entry) => entry.set === "guide" && entry.platform);

test("T-455: each platform page shows, for every version, the steps of the wizard file of that platform", async ({page, context, baseURL, matrix}) => {
  // 14 pages, each a full load in one test: a slow dev-server load in a narrow or dark project must not end the case on the default 60 s.
  test.setTimeout(180_000);
  expect(matrix).not.toBeNull();
  expect(PLATFORM_PAGES.length).toBeGreaterThan(0);
  await openProfiles(context, baseURL, {theme: matrix!.theme});
  for (const entry of PLATFORM_PAGES) {
    const file = JSON.parse(
      readFileSync(path.resolve(__dirname, `../../../packages/ui/src/setup/content/${matrix!.lang}/${entry.platform}.json`), "utf8"),
    ) as WizardFile;
    await page.goto(`/${matrix!.lang}/docs/guide/${entry.id}`);
    for (const version of file.versions) {
      const block = page.locator(`[data-docs-setup="${entry.platform}"][data-docs-setup-version="${version.id}"]`);
      await expect(block, `${entry.id} ${version.id}`).toBeVisible();
      await expect(block.locator("[data-docs-steps]")).toHaveAttribute("data-docs-steps", String(version.steps.filter((step) => !step.verify).length));
    }
  }
});

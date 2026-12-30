import {domainFixture} from "@ctrlz/api-client/testing/adminFixtures.ts";
import {createNodeMock} from "@ctrlz/api-client/testing/nodeMock.ts";
import {createOpsMock} from "@ctrlz/api-client/testing/opsMock.ts";
import {createP7Mock} from "@ctrlz/api-client/testing/p7Mock.ts";
import {expect, test} from "@ctrlz/ui/testing/guard.ts";

import enAdmin from "../../../packages/i18n/messages/en/admin.json";
import enDocs from "../../../packages/i18n/messages/en/docs.json";
import faAdmin from "../../../packages/i18n/messages/fa/admin.json";
import faDocs from "../../../packages/i18n/messages/fa/docs.json";
import {allowAdminErrors, LANGS, openAdmin, type Handlers} from "./admin-support.ts";

// p7 11.1 and 11.2 (P7 lane DOCS): the admin app has an entry in its navigation that leads to the technical documents, and the admin pages that
// a technical page is about carry a link to it. Each link is followed to the page it names, in both languages. Written, not run here (D69): the web
// job on GitHub runs it.

test.beforeEach(({guard}) => allowAdminErrors(guard));

// The pages need the answers of the three mocks that serve them (nodes and domain, certificates and trust, backup); the link itself does not wait for any of them.
function handlers(): Handlers {
  return {
    ...createNodeMock({domain: domainFixture()}).handlers,
    ...createOpsMock().handlers,
    ...createP7Mock().handlers,
  };
}

// The page, the technical page its link leads to, and the id of the link.
const LINKS = [
  {path: "/nodes/enrol", id: "add-a-node"},
  {path: "/domain", id: "change-the-domain"},
  {path: "/certificates", id: "certificates"},
  {path: "/sms", id: "sms-gateways"},
  {path: "/backup", id: "backup"},
  {path: "/backup", id: "restore"},
  {path: "/updates/trust", id: "key-rotation"},
] as const;

for (const {lang, dir} of LANGS) {
  test.describe(`links to the technical documents, ${lang} (${dir})`, () => {
    test.use({viewport: {width: 1280, height: 900}});
    const admin = (lang === "fa" ? faAdmin : enAdmin) as {nav: Record<string, string>; techLinks: Record<string, string>};
    const docs = lang === "fa" ? faDocs : enDocs;

    test("the sidebar has an entry for the technical documents, and it opens their index", async ({page, context, baseURL}) => {
      await openAdmin(context, baseURL, {handlers: handlers()});
      await page.goto(`/${lang}/users`);
      const nav = page.locator("aside.sidebar");
      // The sidebar is a React Aria Tree: its entries are rows (role "row"), not links. The label is `pointer-events: none` (the row's content div
      // takes the pointer), so the click goes to the row, found by its label, the way the panel specs click a sidebar entry. The entry is the last of
      // the list. Sidebar.Content is a scroll area of its own above Sidebar.Footer (the account menu), so a row scrolled to the end of the list must
      // lie clear of the footer, with its centre taking the pointer. Three red runs (50567282512, 50580903548, 50593844539) showed the footer taking
      // the click or the centre. The probable cause, read from the code and to be confirmed by the numbers a red run prints: the footer grew after
      // the one scroll this test made (the account menu drew nothing until /me answered, then took about 53px), which shrinks the scroll area under a
      // list that stays where it was. The product now keeps the footer's height from the first paint (AdminUserMenu, shell.css). The test also
      // follows a late layout change the way a visitor's scroll does: it scrolls the row into view inside the poll, after the fonts are in, and
      // measures after that. The comparison stays exact (no tolerance), and a failure prints every number it was made from (a bare boolean told
      // nothing: review finding DS-1).
      const entry = nav.locator(".sidebar__menu-item").filter({has: page.getByText(admin.nav.docs!, {exact: true})});
      await expect(entry).toBeVisible();
      await page.evaluate(() => document.fonts.ready.then(() => undefined));
      const geometry = () =>
        entry.evaluate(async (row) => {
          await document.fonts.ready;
          const round = (n: number) => Math.round(n * 100) / 100;
          // What a visitor's scroll does: bring the entry into the scroll area, honouring its scroll padding.
          row.scrollIntoView({block: "nearest", behavior: "instant"});
          const box = row.getBoundingClientRect();
          const scroller = row.closest(".sidebar__content");
          const scrollBox = scroller?.getBoundingClientRect();
          const footer = row.closest("aside.sidebar")?.querySelector(".sidebar__footer")?.getBoundingClientRect();
          const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
          return {
            clearOfFooter: footer ? box.bottom <= footer.top : false,
            takesPointer: !!hit && row.contains(hit),
            rowTop: round(box.top),
            rowBottom: round(box.bottom),
            footerTop: footer ? round(footer.top) : null,
            footerHeight: footer ? round(footer.height) : null,
            scrollerTop: scrollBox ? round(scrollBox.top) : null,
            scrollerBottom: scrollBox ? round(scrollBox.bottom) : null,
            scrollTop: scroller ? round(scroller.scrollTop) : null,
            scrollHeight: scroller ? scroller.scrollHeight : null,
            clientHeight: scroller ? scroller.clientHeight : null,
            direction: document.documentElement.dir,
            fontsLoaded: document.fonts.status === "loaded",
            atCentre: hit
              ? {
                  tag: hit.tagName.toLowerCase(),
                  classes: hit.getAttribute("class"),
                  ariaLabel: hit.getAttribute("aria-label"),
                  insideFooter: !!hit.closest(".sidebar__footer"),
                }
              : null,
          };
        });
      // The poll's value is "clear" or the whole measurement as text: toBe prints the received value in full, where toMatchObject printed only the two
      // booleans it was given.
      await expect
        .poll(
          async () => {
            const g = await geometry();
            return g.clearOfFooter && g.takesPointer ? "clear" : JSON.stringify(g);
          },
          {message: "the last sidebar entry lies above the footer and takes the pointer at its centre"},
        )
        .toBe("clear");
      await entry.click();
      await expect(page).toHaveURL(new RegExp(`/${lang}/docs$`));
      await expect(page.getByRole("heading", {level: 1, name: docs.techTitle})).toBeVisible();
      await expect(nav.locator('[data-current="true"]')).toContainText(admin.nav.docs!);
    });

    for (const link of LINKS) {
      test(`${link.path} links to the technical page ${link.id}, and the link leads to it`, async ({page, context, baseURL}) => {
        await openAdmin(context, baseURL, {handlers: handlers()});
        await page.goto(`/${lang}${link.path}`);
        const anchor = page.getByTestId(`tech-doc-link-${link.id}`);
        await expect(anchor).toBeVisible();
        await expect(anchor).toHaveText(admin.techLinks[link.id]!);
        // An address of this app, never one that leaves it.
        expect((await anchor.getAttribute("href")) ?? "").toMatch(new RegExp(`^(/${lang})?/docs/tech/${link.id}$`));
        await anchor.click();
        await expect(page).toHaveURL(new RegExp(`/${lang}/docs/tech/${link.id}$`));
        await expect(page.getByRole("heading", {level: 1}).first()).toBeVisible();
      });
    }
  });
}

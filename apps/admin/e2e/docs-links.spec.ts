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
      // The sidebar is a React Aria Tree: its entries are rows (role "row"), not links. The label is `pointer-events: none` (the row's content div takes
      // the pointer), so the click goes to the row, found by its label, the way the panel specs click a sidebar entry. The entry is the last of the list.
      // Sidebar.Content is a scroll area of its own above Sidebar.Footer (the account menu), so a row scrolled to the end of the list must lie clear of the
      // footer. The first red run (50567282512) showed the footer button taking the click on Playwright's first scroll, so that is asserted here, with the
      // geometry in the failure message, and not taken on trust. The second red run (50580903548) showed the last entry up to half a pixel below the
      // footer (fractional rows, whole-pixel scroll offsets), so shell.css gives Sidebar.Content a 4px padding and scroll-padding at both block ends; the
      // comparison below stays exact (no tolerance), so that room is what it guards.
      const entry = nav.locator(".sidebar__menu-item").filter({has: page.getByText(admin.nav.docs!, {exact: true})});
      await expect(entry).toBeVisible();
      await entry.scrollIntoViewIfNeeded();
      const geometry = () =>
        entry.evaluate((row) => {
          const box = row.getBoundingClientRect();
          const footer = row.closest("aside.sidebar")?.querySelector(".sidebar__footer")?.getBoundingClientRect();
          const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
          return {
            rowBottom: Math.round(box.bottom),
            footerTop: footer ? Math.round(footer.top) : null,
            clearOfFooter: footer ? box.bottom <= footer.top : false,
            takesPointer: !!hit && row.contains(hit),
          };
        });
      await expect.poll(geometry, {message: "the last sidebar entry lies above the footer and takes the pointer at its centre"}).toMatchObject({
        clearOfFooter: true,
        takesPointer: true,
      });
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

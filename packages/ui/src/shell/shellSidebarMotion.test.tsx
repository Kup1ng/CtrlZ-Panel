// @vitest-environment jsdom
import {QueryClient, QueryClientProvider} from "@tanstack/react-query";
import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it, vi} from "vitest";

import common from "../../../i18n/messages/en/common.json";
import errors from "../../../i18n/messages/en/errors.json";
import shell from "../../../i18n/messages/en/shell.json";

// The shell reads matchMedia and ResizeObserver when it is imported; jsdom has neither.
vi.hoisted(() => {
  (globalThis as Record<string, unknown>).matchMedia = (media: string) => ({
    matches: false, media, addEventListener() {}, removeEventListener() {}, addListener() {}, removeListener() {}, dispatchEvent: () => false, onchange: null,
  });
  (globalThis as Record<string, unknown>).ResizeObserver = class {
    observe() {}
    unobserve() {}
    disconnect() {}
  };
});
vi.mock("next/navigation", async (importOriginal) => ({
  ...(await importOriginal<Record<string, unknown>>()),
  useSearchParams: () => new URLSearchParams(),
  usePathname: () => "/preferences/account",
  useRouter: () => ({push: () => undefined, replace: () => undefined, back: () => undefined, prefetch: () => undefined}),
}));

import {AppContextProvider} from "../providers/appContext.tsx";
import {AppShell} from "./AppShell.tsx";
import {panelNav} from "./panelNav.ts";

const labels = {profiles: "P", endpoints: "E", unblock: "U", analytics: "A", statistics: "S", activityLog: "AL", domainTest: "DT", preferences: "Pref", account: "Acc", api: "Api", logout: "Out"};

describe("the sidebar's first render", () => {
  it("draws an open group without the animation wrapper, which a browser that asks for less motion would not draw (React error 418 on every page inside a group)", () => {
    // The server cannot know prefers-reduced-motion. The menu's motion renderer wraps the children of an open group in a div of its own, and
    // the browser leaves it out when it prefers less motion, so the markup of the first render has to be the plain one on both sides. A browser
    // with motion allowed gets the animated one from the render after hydration.
    const html = renderToString(
      <QueryClientProvider client={new QueryClient()}>
        <NextIntlClientProvider locale="en" messages={{common, errors, shell}}>
          <AppContextProvider value="panel">
            <AppShell nav={panelNav(labels)} defaultSidebarOpen>
              <p>page</p>
            </AppShell>
          </AppContextProvider>
        </NextIntlClientProvider>
      </QueryClientProvider>,
    );
    expect(html).toContain("/preferences/account");
    // The attribute is the one the Pro menu puts on the wrapper of an open group (@heroui-pro/react, utils/tree-motion.js: the wrapper is drawn only
    // when neither reduceMotion nor the user's preference is set, and the server never sees the preference). WF2-r1-4: checked against that source.
    expect(html).not.toContain("data-tree-motion-section");
  });
});

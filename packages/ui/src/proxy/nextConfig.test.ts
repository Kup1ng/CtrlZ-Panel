import {readdirSync, readFileSync} from "node:fs";
import {fileURLToPath} from "node:url";

import {locales} from "@ctrlz/i18n/locale.ts";
import type {NextConfig} from "next";
import {unstable_getResponseFromNextConfig} from "next/experimental/testing/server";
import {afterEach, describe, expect, it, vi} from "vitest";

import {endpointHref} from "../endpoints/endpointRoutes.ts";
import {profileHref} from "../profiles/profileRoutes.ts";

// The two next.config.ts files as Next loads them. Both apps depend on what is NOT in them as much as on what is (gate-r8-3):
// - nextRequests.ts answers every `.segments/` and `.segment.rsc` path with a 404 and the `.rsc` redirect cuts the suffix, which is safe only
//   because neither app serves or prefetches such URLs (no cacheComponents, no segment cache);
// - the CSP carries a per-request nonce, and a prerendered shell (ppr, cacheComponents) cannot.
// So a new top-level or `experimental` key fails here, and whoever adds one has to read this comment and the two files above.
const appDir = (name: string) => fileURLToPath(new URL(`../../../../apps/${name}`, import.meta.url));

type Loaded = {
  default: Record<string, unknown> & {experimental?: Record<string, unknown>};
};

async function load(app: string): Promise<Loaded["default"]> {
  // next-intl's plugin looks for ./src/i18n/request.ts from the working directory, which is the app's when Next loads the file.
  vi.spyOn(process, "cwd").mockReturnValue(appDir(app));
  vi.resetModules();
  const loaded = (await import(/* @vite-ignore */ `${appDir(app)}/next.config.ts`)) as Loaded;
  return loaded.default;
}

afterEach(() => vi.restoreAllMocks());

const RECORD = "6f1c1b0e-8f35-4d57-9b8f-1d1c2a3b4c5d";

// The addresses that have no screen of their own, under a shell: the page that only calls redirect(), the address, and where it belongs.
const BARE: Record<string, {page: string; path: string; to: string}[]> = {
  panel: [
    {page: "endpoints/[id]/page.tsx", path: `/endpoints/${RECORD}`, to: endpointHref(RECORD)},
    {page: "profiles/[id]/page.tsx", path: `/profiles/${RECORD}`, to: profileHref(RECORD)},
  ],
  admin: [],
};

function shellPagesThatRedirect(app: string): string[] {
  const shell = `${appDir(app)}/src/app/[locale]/(shell)`;
  return readdirSync(shell, {recursive: true, encoding: "utf8"})
    .map((file) => file.replaceAll("\\", "/"))
    .filter((file) => /(^|\/)page\.tsx$/.test(file) && /\bredirect\(/.test(readFileSync(`${shell}/${file}`, "utf8")))
    .sort();
}

const FORBIDDEN_TOP =["cacheComponents", "ppr", "dynamicIO", "useCache", "cacheLife", "basePath", "assetPrefix", "i18n", "trailingSlash", "skipProxyUrlNormalize", "skipMiddlewareUrlNormalize"];
const FORBIDDEN_EXPERIMENTAL = ["ppr", "cacheComponents", "dynamicIO", "useCache", "clientSegmentCache", "clientParamParsing", "sri", "prerenderEarlyExit", "staleTimes", "cssChunking", "optimisticClientCache"];

describe.each(["panel", "admin"])("next.config.ts of %s (gate-r8-3)", (app) => {
  it("turns on no prerendered shell, no segment cache and no other key that changes what the proxy sees", async () => {
    const config = await load(app);
    for (const key of FORBIDDEN_TOP) expect(config[key], key).toBeUndefined();
    const experimental = config.experimental ?? {};
    for (const key of FORBIDDEN_EXPERIMENTAL) expect(experimental[key], `experimental.${key}`).toBeUndefined();
  });

  it("has only the top-level and experimental keys that were reviewed", async () => {
    const config = await load(app);
    expect(Object.keys(config).sort()).toEqual(
      ["experimental", "headers", "images", "output", "outputFileTracingExcludes", "outputFileTracingRoot", "poweredByHeader", "redirects", "rewrites", "transpilePackages", "turbopack", "webpack"].filter((k) => k in config).sort(),
    );
    // What next-intl's plugin adds on its own is its business. The one key of ours is the body limit (merge-r2-4): it bounds what Next buffers of a
    // request and touches nothing that the two points above rest on, and its value is read in the next case.
    expect(Object.keys(config.experimental ?? {}).filter((k) => !["swcPlugins", "turbo"].includes(k))).toEqual(["proxyClientMaxBodySize"]);
    expect(config.experimental?.proxyClientMaxBodySize).toBe("64kb");
  });

  // Images are unoptimised, so sharp never runs. Its native libvips (LGPL, about thirty URL strings of its own) stays out of the standalone folder and out of the
  // bundle scan; nothing else is left out of the trace.
  it("leaves sharp and its native libraries out of the standalone trace, and nothing else", async () => {
    const config = await load(app);
    expect(config.images).toEqual({unoptimized: true});
    expect(config.outputFileTracingExcludes).toEqual({"*": ["node_modules/.pnpm/sharp@*/**", "node_modules/.pnpm/@img+*/**", "node_modules/sharp/**", "node_modules/@img/**"]});
  });

  // These rules and no more. The first redirect cuts a .rsc suffix (gate-r7-2), the other two of the panel are the bare addresses of the next case.
  // The rewrite takes a name under /_next/static/ that is no file to a route handler (DOS-4): without it [locale]/[...rest] renders a page for it, a
  // flight payload for a .rsc one (gate-r8-1), under the edge limit for files. A plain list is Next's afterFiles, so a real file is served before
  // the rule is looked at; beforeFiles would hide every chunk.
  it("has the .rsc redirect (gate-r7-2), the panel's two of a bare address, the rewrite of a missing file (DOS-4) and no other rule", async () => {
    const config = await load(app);
    const id = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    const bare = [
      {source: `/:locale(fa|en)/endpoints/:id(${id})`, destination: "/:locale/endpoints/:id/clients", permanent: false},
      {source: `/:locale(fa|en)/profiles/:id(${id})`, destination: "/:locale/profiles/:id/filters", permanent: false},
    ];
    expect(await (config.redirects as () => Promise<unknown>)()).toEqual([{source: "/:path(.+)\\.rsc", destination: "/:path", permanent: false}, ...(app === "panel" ? bare : [])]);
    expect(await (config.rewrites as () => Promise<unknown>)()).toEqual([{source: "/_next/static/:path*", destination: "/no-such-file"}]);
  });

  // A shell draws a page only after /me has answered, so the redirect() of a page under it runs in the browser, below a frame that takes presses. A
  // dialog opened in that moment (pushState) makes the router drop the navigation and redirect again, to an address without the dialog (T-248 in
  // apps/panel/e2e/endpoints.spec.ts). So the config answers such an address before any page, and keeps the query. A new page of this kind fails here.
  it("answers each address of its shell that only sends the visitor on before any page, and keeps the query", async () => {
    expect(shellPagesThatRedirect(app)).toEqual(BARE[app]!.map((b) => b.page));
    const nextConfig = (await load(app)) as NextConfig;
    for (const lang of locales) {
      for (const {path, to} of BARE[app]!) {
        const query = `?deviceDialog=configure&deviceId=${RECORD}`;
        const response = await unstable_getResponseFromNextConfig({url: `/${lang}${path}${query}`, nextConfig});
        expect(response.status, `${lang}${path}`).toBe(307);
        const location = new URL(response.headers.get("location")!);
        expect(`${location.pathname}${location.search}`).toBe(`/${lang}${to}${query}`);
        // The screen it lands on, and a name that is no id (the page's own 404), are left alone.
        for (const other of [`/${lang}${to}`, `/${lang}${path.replace(RECORD, "no-such-id")}`]) {
          expect((await unstable_getResponseFromNextConfig({url: other, nextConfig})).status, other).toBe(200);
        }
      }
    }
  });

  it("answers the destination of that rewrite with a few words, never a page", async () => {
    const {GET} = (await import(/* @vite-ignore */ `${appDir(app)}/src/app/no-such-file/route.ts`)) as {GET: () => Response};
    const response = GET();
    expect(response.status).toBe(404);
    expect(response.headers.get("content-type")).toBe("text/plain; charset=utf-8");
    expect(response.headers.get("cache-control")).toContain("no-store");
    expect(await response.text()).toBe("Not Found");
  });

  // S8-r2-5: the share page of the panel is opened from a link that is a secret, and a meta tag comes too late for the first requests of the page
  // (the stylesheets, and the font that a Link header preloads). The one header rule says the policy in the response, for that path only; the admin has none.
  it("has the one header rule of the share page on the panel and no header rule on the admin", async () => {
    const config = await load(app);
    if (app === "admin") {
      expect(config.headers).toBeUndefined();
      return;
    }
    expect(await (config.headers as () => Promise<unknown>)()).toEqual([
      {
        source: "/:locale/s/:path*",
        headers: [
          {key: "Referrer-Policy", value: "no-referrer"},
          {key: "X-Robots-Tag", value: "noindex, nofollow, noarchive"},
        ],
      },
    ]);
  });
});

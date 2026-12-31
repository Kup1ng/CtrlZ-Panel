import path from "node:path";
import type {NextConfig} from "next";
import createMDX from "@next/mdx";
import createNextIntlPlugin from "next-intl/plugin";

const withNextIntl = createNextIntlPlugin("./src/i18n/request.ts");

// The documentation pages are .mdx files of content/, compiled at build into server components (p7 11.2). Plugins are named by string, which is
// the form Turbopack takes: the first turns the explicit id at the end of a heading into the id of the element, the second reads Markdown tables.
// No page evaluates anything in the browser, and an element outside the list of packages/docs is refused by tools/web-lint/check-docs.
const withMDX = createMDX({options: {remarkPlugins: ["@ctrlz/docs/remark/headingIds.mjs", "remark-gfm"]}});

const config: NextConfig = {
  // The workspace packages ship TypeScript source, so Next compiles them.
  transpilePackages: ["@ctrlz/ui", "@ctrlz/icons", "@ctrlz/i18n", "@ctrlz/api-client", "@ctrlz/docs"],
  // Standalone output is what the image runs. In a monorepo it needs the
  // repository root, or the trace misses files outside the app folder.
  output: "standalone",
  outputFileTracingRoot: path.resolve(import.meta.dirname, "../.."),
  // Images are unoptimised (below), so sharp never runs, but Next traces it into the standalone folder together with the native libvips of the
  // build machine (a 15 MB library under LGPL). Leaving them out keeps a library that cannot run and carries about thirty URL strings of its own
  // (XMP and EXIF namespaces, image-format sites) out of the image and out of the URL scan of scripts/check-web-bundle.mjs.
  // These globs did not take effect under Turbopack (GitHub web job run 47495210708 found libvips-cpp.so in .next/standalone), so the "build" script
  // also runs scripts/prune-standalone.mjs, which removes the same folders after the build. The globs stay for a trace that does honour them.
  outputFileTracingExcludes: {
    "*": ["node_modules/.pnpm/sharp@*/**", "node_modules/.pnpm/@img+*/**", "node_modules/sharp/**", "node_modules/@img/**"],
  },
  poweredByHeader: false,
  // Next holds up to this much of every non-GET body in memory for each open request (default 10 MB), and writes the request URI into its log
  // when a body passes it. No page takes a body of more than a few hundred bytes, and Caddy refuses a larger one before it gets here
  // (web_rules); this is the second line, for a deployment that runs the container without Caddy (merge-r2-4).
  experimental: {proxyClientMaxBodySize: "64kb"},
  // Unoptimised images avoid `sharp` and a writable image cache at run time.
  images: {unoptimized: true},
  // Next removes one trailing ".rsc" from the path before the proxy runs, but the App Router renders the raw path, so the proxy (and the
  // gate in it) judged a different string than the router rendered, and any unknown name written with ".rsc" got a soft 200 flight payload
  // from the catch-all (gate-r7-2). The proxy cannot see the raw path (request.url is already stripped), but redirects run first, on the
  // raw one. Neither app serves a ".rsc" file (the client router uses the rsc header and "?_rsc="), so the suffix is cut here and the
  // answer is then the plain path's own. A name with several suffixes loses one per hop.
  //
  // The bare address of an Endpoint or a profile is answered here too, before any page. Their page.tsx also calls redirect(), but the shell draws a
  // page only after /me has answered, so that redirect ran in the browser, under a frame that already took presses. A press there opens its dialog
  // with pushState, which makes the router drop the pending navigation, draw the bare page again and redirect again, to an address without the
  // dialog: the press was lost, and so was a dialog named in the bare address itself. A redirect of this file keeps the query. The id has the shape
  // of isUuid, so any other name still reaches the page and its 404.
  async redirects() {
    const id = "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}";
    return [
      {source: "/:path(.+)\\.rsc", destination: "/:path", permanent: false},
      {source: `/:locale(fa|en)/endpoints/:id(${id})`, destination: "/:locale/endpoints/:id/clients", permanent: false},
      {source: `/:locale(fa|en)/profiles/:id(${id})`, destination: "/:locale/profiles/:id/filters", permanent: false},
    ];
  },
  // A name under /_next/static/ that is no file must render no page: the edge counts that prefix as files (Caddyfile, DOS-4). Next has a plain 404
  // of its own for it, but reaches it only when no route matches, and [locale]/[...rest] matches `_next` as a locale. These rules are matched after
  // the real files are looked up and before any dynamic route (afterFiles, which is what a plain list is).
  async rewrites() {
    return [{source: "/_next/static/:path*", destination: "/no-such-file"}];
  },
  // The share page is opened from a link that is itself the secret (spec p3 7.2). Its metadata tags set the same policy, but a meta tag comes after
  // the stylesheet links of the head, and the Dana preload is a Link header that the browser fetches before it parses a byte, so those first
  // requests would go out with the default policy and a Referer that holds the link. The response header is in force before any of them. Behind Caddy
  // the same header is added to every answer; this is the guard for a container that runs without it, behind a proxy that logs headers (S8-r2-5).
  async headers() {
    return [
      {
        source: "/:locale/s/:path*",
        headers: [
          {key: "Referrer-Policy", value: "no-referrer"},
          {key: "X-Robots-Tag", value: "noindex, nofollow, noarchive"},
        ],
      },
    ];
  },
};

export default withNextIntl(withMDX(config));

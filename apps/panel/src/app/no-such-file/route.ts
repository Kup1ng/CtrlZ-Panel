// next.config.ts rewrites a name under /_next/static/ that is no file to here. Without it the catch-all of [locale] renders the not-found page
// for it, and the edge lets far more requests through under that prefix than it lets pages (Caddyfile, DOS-4). The proxy has set the CSP and
// the other headers already. A few words, and the cache line of Next's own 404: the name may be a real file after the next release.
export function GET(): Response {
  return new Response("Not Found", {
    status: 404,
    headers: {"content-type": "text/plain; charset=utf-8", "cache-control": "private, no-cache, no-store, max-age=0, must-revalidate"},
  });
}

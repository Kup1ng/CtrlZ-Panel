import {readFileSync} from "node:fs";
import {fileURLToPath} from "node:url";

import {describe, expect, it} from "vitest";

import {permissionsPolicy} from "./headers.ts";
import {staticPaths} from "./matcher.ts";

// Merge item A1 (web-merge-items.md). The Caddyfile repeats the Permissions-Policy of each app as a literal,
// because Caddy cannot import a TypeScript function. `permissionsPolicy('panel')` and `permissionsPolicy('admin')`
// are the only source of the value (spec 15.1), so this test reads the file and compares, the way the scan for
// Next's minimal-mode switch reads deploy/. A shared string, or a copy that drifted, would give the admin host
// passkey ceremonies again (gate-r2-18) or take them from the panel, and no other test would see it until the Caddy run.
const text = readFileSync(fileURLToPath(new URL("../../../../deploy/compose/caddy/Caddyfile", import.meta.url)), "utf8");
const lines = text.split("\n").filter((line) => !/^\s*#/.test(line));

/** The top-level blocks of the file, by their first line (`{$CTRLZ_PANEL_HOST:panel.localhost} {`, `(hardening) {`, `:443 {`). */
function blocks(): Map<string, string[]> {
  const out = new Map<string, string[]>();
  let current: string[] | undefined;
  for (const line of lines) {
    if (/^\S.*\{$/.test(line)) {
      current = [];
      out.set(line.slice(0, -2).trim() || "{global}", current);
    } else if (line === "}") current = undefined;
    else if (current) current.push(line);
  }
  return out;
}

const imports = (body: string[]): string[] => body.flatMap((line) => /^\s*import hardening "([^"]*)"\s*$/.exec(line)?.[1] ?? []);

describe("the Permissions-Policy of the Caddyfile (merge item A1)", () => {
  const all = blocks();
  const site = (host: string): string[] => {
    const entry = [...all].find(([name]) => name.startsWith(`{$CTRLZ_${host}_HOST:`));
    expect(entry, `a site block for ${host}`).toBeDefined();
    return entry![1];
  };

  it("hardening takes the string as its argument and writes no policy of its own", () => {
    const body = all.get("(hardening)")!.join("\n");
    expect(body).toContain("Permissions-Policy {args[0]}");
    expect(body, "interest-cohort is obsolete (gate-r2-18)").not.toContain("interest-cohort");
    expect(body).not.toContain("publickey-credentials");
  });

  it("the panel site, and its error route, write exactly permissionsPolicy('panel')", () => {
    const found = imports(site("PANEL"));
    expect(found.length, "the site and its handle_errors both import it").toBeGreaterThanOrEqual(2);
    for (const value of found) expect(value).toBe(permissionsPolicy("panel"));
  });

  it("the admin site, and its error route, write exactly permissionsPolicy('admin')", () => {
    const found = imports(site("ADMIN"));
    expect(found.length).toBeGreaterThanOrEqual(2);
    for (const value of found) expect(value).toBe(permissionsPolicy("admin"));
  });

  it("the two strings differ in the passkey features and in nothing else", () => {
    expect(permissionsPolicy("panel")).toContain("publickey-credentials-get=(self)");
    expect(permissionsPolicy("admin")).toContain("publickey-credentials-get=()");
    expect(permissionsPolicy("admin")).not.toContain("publickey-credentials-create=(self)");
  });

  it("every other import of hardening (the catch-all site) is one of the two, and both are there", () => {
    const rest = [...all].filter(([name]) => name !== "(hardening)" && !name.startsWith("{$CTRLZ_")).flatMap(([, body]) => imports(body));
    expect(new Set(rest)).toEqual(new Set([permissionsPolicy("panel"), permissionsPolicy("admin")]));
  });

  it("no policy is written anywhere but in an import of hardening, so a shared value cannot come back", () => {
    const literal = lines.filter((line) => line.includes("publickey-credentials") && !/^\s*import hardening "/.test(line));
    expect(literal).toEqual([]);
  });
});

describe("where the web rules sit (merge item A5 to A12)", () => {
  it("web_rules is imported only inside the web handle of a site, never in the API handle or at site level", () => {
    const all = blocks();
    let seen = 0;
    for (const [name, body] of all) {
      if (!name.startsWith("{$CTRLZ_")) {
        expect(body.join("\n"), `${name} imports no web rule`).not.toContain("import web_rules");
        continue;
      }
      let handle = "";
      for (const line of body) {
        const open = /^\thandle(?: (\S+))? \{$/.exec(line);
        if (open) handle = open[1] ?? "(web)";
        else if (/^\t\}$/.test(line)) handle = "";
        if (/^\t\timport web_rules$/.test(line)) {
          expect(handle, `${name}: web_rules must be inside the unmatched handle`).toBe("(web)");
          seen++;
        }
        if (/^\timport web_rules/.test(line)) throw new Error(`${name}: web_rules at site level`);
      }
    }
    expect(seen, "both sites import it").toBe(2);
  });

  it("the web rules never name /api, which uses PATCH, PUT and DELETE", () => {
    const body = blocks().get("(web_rules)")!.join("\n");
    expect(body).not.toContain("/api");
    expect(body).toContain("not method GET HEAD POST");
  });

  it("the headers that Next's client sends on every Link prefetch are never deleted", () => {
    const body = blocks().get("(web_rules)")!.join("\n");
    for (const name of ["Next-Router-Prefetch", "Next-Router-Segment-Prefetch", "rsc"]) expect(body).not.toMatch(new RegExp(`request_header -${name}\\b`, "i"));
  });
});

// Review round 2 of the web merge (merge-r2-1, -2, -4, -5, -6, -17). The edge cases themselves need Caddy and run in step 10 of
// ci-web.sh; these read the file, so a rule that is edited away or loosened fails before that run.
describe("the body limit and the raw-target rules of the web handle (merge-r2)", () => {
  const rules = () => blocks().get("(web_rules)")!.join("\n");

  it("a body over 9999 bytes is refused at the edge, an unsized POST is a 411, and each web reverse_proxy buffers more than the cap (merge-r2-4, merge-r3-5, merge-r3-6)", () => {
    expect(rules()).toMatch(/request_body \{\n\t\tmax_size 9999B\n\t\}/);
    // The claim site (D82) proxies to the api only and has its own 1 KB cap, so this rule is read on the two web sites.
    const sites = [...blocks()].filter(([name]) => name.startsWith("{$CTRLZ_PANEL_HOST:") || name.startsWith("{$CTRLZ_ADMIN_HOST:"));
    expect(sites).toHaveLength(2);
    for (const [name, body] of sites) {
      const web = /reverse_proxy web-(?:panel|admin):3000 \{\n\t\t\trequest_buffers (\d+)KB\n\t\t\tunhealthy_request_count \d+\n\t\t\}/.exec(body.join("\n"));
      expect(web, `${name}: the web reverse_proxy sets request_buffers`).not.toBeNull();
      // KB is 1000 bytes in Caddy. Every open POST holds this much of Caddy's memory until the read deadline, so it is small (merge-r3-5): a sign-in form is a few hundred bytes.
      expect(Number(web![1]) * 1000, `${name}: request_buffers is more than max_size, or a body of exactly the buffer size is cut in the middle at Next`).toBeGreaterThan(9999);
      expect(Number(web![1]), `${name}: a larger buffer moves the slow-upload memory hold into Caddy`).toBeLessThanOrEqual(16);
      // The API keeps its own limits: a body cap here would break a real request.
      expect(body.join("\n")).not.toMatch(/reverse_proxy (?:api|admin):808\d \{[^}]*request_buffers/);
    }
    // The cap sits in the web rules only: it must not reach /api. The claim site has one more, a 1 KB cap on its own press route.
    const claim = [...blocks()].find(([name]) => name.startsWith("{$CTRLZ_CLAIM_HOST:"))![1].join(String.fromCharCode(10));
    expect(claim.match(/request_body/g), "the claim site caps its press body").toHaveLength(1);
    expect(claim).toContain("request_body {\n\t\t\tmax_size 1KB\n\t\t}");
    expect(lines.join(String.fromCharCode(10)).match(/request_body/g), "one cap in the web rules and one on the claim press").toHaveLength(2);
    expect(rules()).toContain('@post_unsized {\n\t\tmethod POST\n\t\tnot header Content-Length *\n\t}\n\trespond @post_unsized "Length Required" 411');
    // On Caddy 2.11.8+ request_body answers an announced length over the cap first; this line stays as the defence for an older Caddy.
    expect(rules()).toContain('respond @body_too_large "Payload Too Large" 413');
  });

  // O13-r2-3, r3-3. A bundle chunk of 1 MiB cannot arrive in a flat 15 s over a throttled link, and request_body of Caddy 2.11.9 has no read window (it knows
  // max_size and set only; a read_timeout line there stops the whole server from starting, which is what the first run of this change did). So no site or
  // handle block carries a read window, and the one pace of the listener is the one the admin's chunk route also uses.
  it("no site block moves a read deadline: request_body has no read_timeout, and the listener has one pace", () => {
    expect(text, "request_body has no read_timeout or write_timeout in Caddy 2.11.9").not.toMatch(/^\s*(read_timeout|write_timeout)\b/m);
    const global = text.slice(0, text.indexOf("\n}\n"));
    // 15 s without progress and 32 KB/s at the least: 47 s for 1 MiB, under the 60 s that read_body leaves.
    expect(global).toContain("read_body_idle 15s 32768");
    expect(global).toMatch(/read_body 60s/);
  });

  // Caddy has no read deadline unless one is set, and request_buffers holds a body in Caddy's heap while it is read (merge-r3-5, merge-r3-12).
  it("the global block sets a header and a body read deadline", () => {
    // The first block of the file has no name, so blocks() does not read it: it ends at the first closing brace in column 0.
    const global = text.slice(0, text.indexOf("\n}\n"));
    // HTTP/1.1 and HTTP/2 only (D82): no HTTP/3 listener and no Alt-Svc, because only a completed TCP handshake proves the address a claim press names.
    expect(global).toMatch(/servers \{\n(?:\t\t#.*\n)*\t\tprotocols h1 h2\n\t\tmax_header_size 48KB\n\t\ttimeouts \{\n\t\t\tread_header 10s\n\t\t\tread_body 60s\n\t\t\tread_body_idle 15s 32768\n\t\t\}\n\t\}/);
  });

  // CONTAINERS-1, DOS-1. The header limit is what one anonymous request can send, so it is about as small as the web rules allow: just
  // above the longest router state tree they let through. It does not bound the memory of a connection, which follows the number of fields
  // and Trailer names: deploy/caddy_renders_test.go asks the real Caddy for that. Mutation caught: 32KB.
  it("the header limit holds the longest router state tree the web rules let through", () => {
    const limit = /^\t\tmax_header_size (\d+)KB$/m.exec(text);
    expect(limit, "max_header_size is written in KB, which is 1000 bytes").not.toBeNull();
    const tree = /@tree_long expression \{header\.Next-Router-State-Tree\}\.size\(\) > (\d+)/.exec(rules());
    expect(tree, "the length rule of the router state tree").not.toBeNull();
    // 4 KiB of room for the request line, the cookies and the other headers of a navigation.
    expect(Number(limit![1]) * 1000).toBeGreaterThanOrEqual(Number(tree![1]) + 4096);
  });

  // PEDGE review 2 (S2-1). One connection with the most fields Go accepts held about 150 MiB of Caddy. The container test holds that shape
  // against the small profile's limit; this one catches the limit lowered without Docker.
  it("every profile gives Caddy at least 256 MiB, which one worst-case connection fits", () => {
    for (const profile of ["small", "standard"]) {
      const settings = readFileSync(fileURLToPath(new URL(`../../../../deploy/compose/profiles/${profile}.env`, import.meta.url)), "utf8");
      const found = /^MEM_EDGE=(\d+)m$/m.exec(settings);
      expect(found, `MEM_EDGE of the ${profile} profile`).not.toBeNull();
      expect(Number(found![1]), `MEM_EDGE of the ${profile} profile`).toBeGreaterThanOrEqual(256);
    }
  });

  // PEDGE review 1. Caddy holds an encoder, about 2 MiB of zstd, for every compressed answer a client does not read, so one connection
  // passes its memory. deploy/caddy_renders_test.go asks the real Caddy. Mutation caught: an `encode` line anywhere.
  it("Caddy compresses nothing", () => {
    expect(lines.filter((line) => /^\s*encode\b/.test(line))).toEqual([]);
  });

  // CONTAINERS-1. The Cookie field is the one Go copies for each request, so it has a limit of its own with an empty answer, which nothing
  // holds. Mutations caught: the limit changed, counted in characters and not bytes, or given a body, and a handle that proxies, serves or
  // writes text without it, or with it where Caddy would not run it first.
  it("every handle that waits for a body or writes one refuses a cookie over 16000 bytes first", () => {
    expect(blocks().get("(cookie_cap)")).toEqual(["\t@huge_cookie expression bytes({header.Cookie}).size() > 16000", "\trespond @huge_cookie 431"]);
    expect(rules()).toMatch(/^\timport cookie_cap$/m);
    let checked = 0;
    for (const [name, body] of blocks()) {
      if (!name.startsWith("{$CTRLZ_")) continue;
      let handle: string[] | undefined;
      for (const line of body) {
        if (/^\thandle(_path)?( \S+)? \{$/.test(line)) handle = [line];
        else if (handle && line === "\t}") {
          const text = handle.join("\n");
          if (/reverse_proxy|file_server|respond "[^"]/.test(text)) {
            expect(text, `${name}: ${handle[0]!.trim()}`).toMatch(/^\t\timport (cookie_cap|web_rules)$/m);
            // The cap is a `respond`, and Caddy runs each of these before a `respond` written beside it, wherever the lines stand.
            expect(text, `${name}: ${handle[0]!.trim()}: the cap comes first`).not.toMatch(/^\t\t(redir|handle|handle_path|route|abort|error)\b/m);
            checked++;
          }
          handle = undefined;
        } else handle?.push(line);
      }
    }
    // The API and the pages of both apps, the profile link, the address question of a new node, and the claim host's text, page and press.
    expect(checked).toBe(9);
  });

  // DOS-4. These read the file; deploy/caddy_renders_test.go asks the real Caddy what the counts do.
  // Mutations caught: a count removed or changed, the files dialled under the name the pages use (one count for both), a count on an
  // API proxy, max_conns_per_host (which queues inside Caddy), and fail_duration (which would turn one failed request into a minute
  // of 503 for everyone).
  it("each web site proxies its files and its pages under two names with a count each, and no API proxy has one (DOS-4)", () => {
    for (const app of ["panel", "admin"]) {
      const body = [...blocks()].find(([name]) => name.startsWith(`{$CTRLZ_${app.toUpperCase()}_HOST:`))![1].join("\n");
      expect(body, `${app}: the files`).toContain(`\t\treverse_proxy @next_file web-${app}.:3000 {\n\t\t\trequest_buffers 16KB\n\t\t\tunhealthy_request_count 128\n\t\t}`);
      expect(body, `${app}: the pages`).toContain(`\t\treverse_proxy web-${app}:3000 {\n\t\t\trequest_buffers 16KB\n\t\t\tunhealthy_request_count 20\n\t\t}`);
      expect(body.match(/unhealthy_request_count/g), `${app}: two counts in the site`).toHaveLength(2);
      // GET / from this machine has a line of its own with no count, so a full one never fails the host tool's end test. Without the source
      // rule the line would be a way to the renderer with no bound.
      expect(body, `${app}: the host's GET /`).toContain(`\t\t@host_root {\n\t\t\tmethod GET HEAD\n\t\t\tremote_ip private_ranges\n\t\t\texpression {http.request.uri}.matches('^/([?]|$)')\n\t\t}\n\t\treverse_proxy @host_root web-${app}:3000 {\n\t\t\trequest_buffers 16KB\n\t\t}\n`);
      expect(body, `${app}: the error route says when to come back`).toMatch(/handle_errors \{\n\t\timport hardening "[^"]*"\n\t\timport web_busy\n\t\trespond "" \{err\.status_code\}/);
    }
    expect(lines.join("\n")).not.toMatch(/^\s*(max_conns_per_host|fail_duration|unhealthy_status|unhealthy_latency)\b/m);
  });

  // The line with no count must take nothing that renders. Mutations caught: a prefix (`^/`, every page), and a query that is read as part
  // of the path.
  it("only / as written, with or without a query, is on the line with no count", () => {
    const sources = [...text.matchAll(/^\t\t\texpression \{http\.request\.uri\}\.matches\('([^']*)'\)$/gm)].map((m) => m[1]!);
    expect(sources, "one matcher for each web site").toHaveLength(2);
    expect(sources[1]).toBe(sources[0]);
    const root = new RegExp(sources[0]!);
    for (const uri of ["/", "/?", "/?x=1", "/?next=%2Ffa"]) expect(root.test(uri), uri).toBe(true);
    for (const uri of ["//", "/fa", "/fa/login", "/%2F", "/.", "/fa?/", "/_next/static/a.js"]) expect(root.test(uri), uri).toBe(false);
  });

  // The files have the far larger count, so whatever matches as a file must be something Next renders no page for. Mutations caught: the
  // path matcher (which ignores case and reads the decoded path), a prefix with no anchor, and a file name with no end.
  it("only a build file or a file of public/, as written, is counted as a file (DOS-4)", () => {
    const sources = [...text.matchAll(/^\t\t@next_file expression \{http\.request\.uri\}\.matches\('([^']*)'\)$/gm)].map((m) => m[1]!);
    expect(sources, "one matcher for each web site").toHaveLength(2);
    expect(sources[1]).toBe(sources[0]);
    const file = new RegExp(sources[0]!);
    for (const uri of ["/_next/static/chunks/a.js", "/_next/static/media/x.woff2?v=1", "/_next/static/x", "/logo.png", "/icon.png?abc"]) expect(file.test(uri), uri).toBe(true);
    for (const uri of ["/", "/fa/login", "/_NEXT/static/a.js", "/_next/Static/a.js", "/%5Fnext/static/a.js", "//_next/static/a.js", "/fa/_next/static/a.js",
      "/fa/login?/_next/static/a.js", "/fa/logo.png", "/logo.png/x", "/logo.pngx", "/icon.png.rsc", "/_next/data/x.json"]) expect(file.test(uri), uri).toBe(false);
  });

  // merge-r3-4. A target that is not origin-form never reaches Next. It is the first respond of the rules, so nothing is judged on it first.
  it("a request target that does not start with a slash is a 400 before every other rule", () => {
    const body = rules();
    expect(body).toContain("@bad_target not expression {http.request.uri}.matches('^/')");
    const first = body.split("\n").find((l) => l.trim().startsWith("respond "));
    expect(first?.trim()).toBe("respond @bad_target 400");
    const origin = /^\//;
    for (const target of ["*", "x:*?t=CANARYTOKEN", "x:https://evil.example/x", "", "x:/fa/login"]) expect(origin.test(target), target).toBe(false);
    for (const target of ["/", "/fa/login?next=%2Ffa", "/_next/static/a.js"]) expect(origin.test(target), target).toBe(true);
  });

  // merge-r4-4. Caddy's automatic redirect on port 80 writes `https://{host}{uri}` for any target, and Go gives an opaque target (`x:@evil.example/`)
  // a request URI with no scheme, so the Location became `https://panel.localhost@evil.example/`. The redirect is the Caddyfile's own, after the same
  // 400 for a target that is not origin-form. Both halves are pinned: with the automatic redirect on, the site would be shadowed or doubled.
  it("port 80 is a site of its own that refuses a non-origin target and then redirects, and the automatic redirect is off", () => {
    const global = text.slice(0, text.indexOf("\n}\n"));
    expect(global).toMatch(/^\tauto_https disable_redirects$/m);
    const site = blocks().get("http://");
    expect(site, "an http:// site").toBeDefined();
    const body = site!.join("\n");
    expect(body).toContain("import quiet_log");
    expect(body).toContain("@bad_target not expression {http.request.uri}.matches('^/')");
    // Caddy sorts the directives of a site block and puts redir before respond; only a route keeps the order they are written in.
    expect(site!.map((l) => l.trim()).filter((l) => /^(route|respond|redir) /.test(l)), "the two answers stand inside a route, in this order").toEqual(["route {", "respond @bad_target 400", "redir https://{host}{uri} 308"]);
    const order = site!.map((l) => l.trim()).filter((l) => l.startsWith("respond ") || l.startsWith("redir "));
    expect(order, "the refusal comes before the redirect, and nothing else answers").toEqual(["respond @bad_target 400", "redir https://{host}{uri} 308"]);
    expect(body, "no web or API handle on port 80").not.toMatch(/reverse_proxy|import web_rules|import hardening/);
    // The opaque spellings of the review: neither starts with a slash, so both are refused before the redirect can name another host.
    for (const target of ["x:@evil.example/", "x:.evil.example/"]) expect(/^\//.test(target), target).toBe(false);
  });

  // merge-r3-2. Two non-terminal header handlers write Allow, and the file rule comes last so it wins on a file path. Swapping them would
  // advertise POST on /logo.png, and only the Caddy case would notice.
  it("the Allow header of the page rule comes before the one of the file rule, and each names its own methods", () => {
    const body = rules();
    const page = body.indexOf('header @method_not_allowed Allow "GET, HEAD, POST"');
    const file = body.indexOf('header @file_not_read Allow "GET, HEAD"');
    expect(page).toBeGreaterThan(-1);
    expect(file).toBeGreaterThan(page);
  });

  // The files of public/ and the root metadata skip the proxy, so only this rule keeps Next's bare 500 away from a POST on them. Catches: a
  // new file there (such as the panel's /ctrlz-linux.sh) with no line in the rule.
  it("the file rule names every static file of both apps", () => {
    const rule = /@file_not_read \{\s*path ([^\n]*)/.exec(rules());
    expect(rule, "the @file_not_read matcher").not.toBeNull();
    const named = rule![1]!.trim().split(/\s+/);
    for (const app of ["panel", "admin"]) {
      const paths = staticPaths(fileURLToPath(new URL(`../../../../apps/${app}`, import.meta.url)));
      expect(paths.length, app).toBeGreaterThan(0);
      for (const path of paths) expect(named, `${app} ${path}`).toContain(path);
    }
  });

  it("the length expression refuses 10000 bytes and more, and leaves a real form and the cap alone", () => {
    const line = rules().split("\n").find((l) => l.includes("@body_too_large"))!;
    const re = new RegExp(line.slice(line.indexOf(".matches('") + ".matches('".length, line.lastIndexOf("')")));
    for (const n of ["10000", "200000", "0010000", "99999999999"]) expect(re.test(n), n).toBe(true);
    for (const n of ["0", "12", "400", "9999", "09999", ""]) expect(re.test(n), n).toBe(false);
  });

  it("the .json exception of the data rule is read from the request target as written, so %2Ejson and .js%6Fn are Caddy's 404", () => {
    expect(rules()).toContain("not expression {http.request.uri}.matches('^[^?]*[.]json([?]|$)')");
    expect(rules()).not.toMatch(/not path_regexp/);
  });

  it("a percent-escaped slash, backslash or dot under /_next/ is refused on the raw target, and so is a dot segment", () => {
    expect(rules()).toContain("@next_escaped expression {http.request.uri}.matches('(?i)^/_next/[^?]*%(2f|5c|2e)')");
    expect(rules()).toContain("respond @next_escaped \"Not Found\" 404");
    expect(rules()).toContain("@dot_segment expression {http.request.uri.path}.matches('(^|/)[.][.]?(/|$)')");
    expect(rules()).toContain("respond @dot_segment 404");
  });

  it("the .rsc rule lets the dot match a decoded newline", () => {
    expect(rules()).toContain("@rsc_static path_regexp (?is)^/_next/static/.*\\.rsc$");
  });

  // The same expressions, run as the regular expression engine of Caddy (RE2) would read them: JavaScript has the same syntax for
  // everything used here. A rule that never matches the spelling it exists for fails here and not only on the stack.
  it("the expressions of the rules match the spellings they exist for and leave the real names alone", () => {
    const pattern = (marker: string) => {
      const line = rules().split("\n").find((l) => l.includes(marker))!;
      return line.slice(line.indexOf(".matches('") + ".matches('".length, line.lastIndexOf("')")).replace(/^\(\?i\)/, "");
    };
    const json = new RegExp(pattern("[.]json("));
    expect(json.test("/_next/data/abc/fa/login.json")).toBe(true);
    expect(json.test("/_next/data/abc/fa/login.json?x=1")).toBe(true);
    for (const raw of ["/_next/data/abc/fa/login%2Ejson", "/_next/data/abc/fa/login%2ejson", "/_next/data/abc/fa/login.js%6Fn", "/_next/data/abc/fa/login", "/_next/data/abc/x?y=.json"]) {
      expect(json.test(raw), raw).toBe(false);
    }
    const escaped = new RegExp(pattern("@next_escaped"), "i");
    for (const raw of ["/_next/data/abc/..%2f..%2fx", "/_next/static/..%2F..%2Fa.rsc", "/_next/data/abc/fa/login%2Ejson", "/_next/static/a%5Cb"]) expect(escaped.test(raw), raw).toBe(true);
    for (const real of ["/_next/static/chunks/app/%5Blocale%5D/page-1a2b.js", "/_next/static/media/Dana.woff2", "/_next/data/abc/fa/login.json", "/_next/image?url=%2Flogo.png", "/fa/login%2F"]) {
      expect(escaped.test(real), real).toBe(false);
    }
    const dots = new RegExp(pattern("@dot_segment"));
    for (const decoded of ["/_next/data/x/../y", "/a/./b", "/..", "/a/..", "/%2e%2e/x".replace(/%2e/g, ".")]) expect(dots.test(decoded), decoded).toBe(true);
    for (const real of ["/fa/login", "/.well-known/x", "/a/..b", "/a/b..", "/_next/static/chunks/a.b.js"]) expect(dots.test(real), real).toBe(false);
  });
});

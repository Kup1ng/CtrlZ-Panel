import {describe, expect, it} from "vitest";

import {checkToken, hasRefusedToken, tagsWithPending} from "./rulesToken.ts";

const ok = (raw: string) => {
  const r = checkToken(raw);
  return r.ok ? r.value : `refused:${r.reason}`;
};

describe("checkToken (FE-08)", () => {
  it("takes the host out of a pasted address", () => {
    expect(ok("https://Example.com/path?q=1#top")).toBe("example.com");
    expect(ok("http://user:pw@example.com:8080/a")).toBe("example.com");
    expect(ok("//cdn.example.com/x.js")).toBe("cdn.example.com");
    expect(ok("example.com/a/b")).toBe("example.com");
    expect(ok("example.com:443")).toBe("example.com");
    expect(ok("Example.COM.")).toBe("example.com");
  });

  it("writes the digits of a number as ASCII and leaves the digits of a name as they were typed", () => {
    // A Geo or AS token and a port are numbers.
    expect(ok("@AS۱۲۳۴")).toBe("@AS1234");
    expect(ok("!@٢٣")).toBe("!@23");
    expect(ok("example.com:۴۴۳")).toBe("example.com");
    expect(ok("https://example.com:٨٠٨٠/x")).toBe("example.com");
    // A name: Persian digits are valid in an IDN label, so turning them into ASCII would make a rule for another site (PF-r1-4).
    expect(ok("abc۱.ir")).toBe("abc۱.ir");
    expect(ok("۱۲۳.example.com")).toBe("۱۲۳.example.com");
    expect(ok("site٢.example.com")).toBe("site٢.example.com");
  });

  it("still refuses an address typed with Persian digits", () => {
    expect(ok("۱۹۲.۱۶۸.۱.۱")).toBe("refused:ip");
  });

  it("lets wildcards, Geo tokens, AS numbers and Persian names through", () => {
    expect(ok("*.example.com")).toBe("*.example.com");
    expect(ok("ad*.example.com")).toBe("ad*.example.com");
    expect(ok("@IR")).toBe("@IR");
    expect(ok("!#DE")).toBe("!#DE");
    expect(ok("@AS12345")).toBe("@AS12345");
    expect(ok("نمونه.ایران")).toBe("نمونه.ایران");
    expect(ok("localhost")).toBe("localhost");
    expect(ok("_dmarc.example.com")).toBe("_dmarc.example.com");
  });

  it("refuses an IP address, whatever its form", () => {
    expect(ok("192.168.1.1")).toBe("refused:ip");
    expect(ok("http://10.0.0.1/admin")).toBe("refused:ip");
    expect(ok("[2001:db8::1]")).toBe("refused:ip");
    expect(ok("2001:db8::1")).toBe("refused:ip");
  });

  it("refuses what cannot be a name", () => {
    for (const bad of ["", "   ", "a..b.com", ".example.com", "exa mple.com", "-a.com", "a-.com", "exa$mple.com", "a".repeat(64) + ".com", "https://"]) {
      expect(ok(bad), bad).toBe("refused:invalid");
    }
  });
});

describe("tagsWithPending", () => {
  it("counts the names of the pending text that pass the check, and none that do not", () => {
    expect(tagsWithPending(["a.com"], "HTTPS://B.com/x 10.0.0.1 bad..name")).toEqual(["a.com", "b.com"]);
    expect(tagsWithPending(["a.com"], "10.0.0.1")).toEqual(["a.com"]);
    expect(tagsWithPending(["a.com"], "A.com")).toEqual(["a.com"]);
  });
});

describe("hasRefusedToken (PF-r1-3)", () => {
  it("is true when any name in the box is refused, and false for a box of good names or an empty one", () => {
    expect(hasRefusedToken("b.com 10.0.0.1")).toBe(true);
    expect(hasRefusedToken("10.0.0.1")).toBe(true);
    expect(hasRefusedToken("b.com, c.com")).toBe(false);
    expect(hasRefusedToken("")).toBe(false);
    expect(hasRefusedToken("   ")).toBe(false);
  });
});

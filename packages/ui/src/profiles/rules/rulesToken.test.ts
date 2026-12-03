import {describe, expect, it} from "vitest";

import {checkToken, tagsWithPending} from "./rulesToken.ts";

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

  it("writes Persian and Arabic digits as ASCII", () => {
    expect(ok("۱۲۳.example.com")).toBe("123.example.com");
    expect(ok("site٢.example.com")).toBe("site2.example.com");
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

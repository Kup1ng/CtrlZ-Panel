import {createHash} from "node:crypto";
import {readFileSync} from "node:fs";
import path from "node:path";

import {GENERATOR_IDS} from "@ctrlz/api-client/hooks/setup.ts";
import {describe, expect, it} from "vitest";

import type {Guide, ScriptText} from "./guide.ts";
import {LINUX_GENERATOR, REMOVE_COMMAND, STATUS_COMMAND, downloadCommands, installCommand} from "./linuxScript.ts";
import {PLATFORMS, automaticOf} from "./platforms.ts";

// The Linux script's Automatic Setup (p6-ops 9.9, T-367): the commands the page gives, and the words of both languages, held against the
// script itself, so a flag or a file the script no longer has cannot stay on the page.

const root = path.join(import.meta.dirname, "../../../..");
const scriptBytes = readFileSync(path.join(root, "scripts/client/ctrlz-linux.sh"));
const script = scriptBytes.toString("utf8");
const guide = (lang: "fa" | "en") => JSON.parse(readFileSync(path.join(import.meta.dirname, "content", lang, "linux.json"), "utf8")) as Guide;
const text = (lang: "fa" | "en"): ScriptText => guide(lang).script!;

const ORIGIN = "https://panel.example.test";

describe("the commands of the page", () => {
  // Catches: a hash of another file, an address other than the panel's own, `curl` saving an error page as the script (`-f`), and one space
  // between the hash and the name, which `sha256sum -c` refuses as a malformed line.
  it("downloads from the panel's own address and checks the hash of the script that is served", () => {
    const hash = createHash("sha256").update(scriptBytes).digest("hex");
    expect(downloadCommands(ORIGIN).split("\n")).toEqual([`curl -fsSLO ${ORIGIN}/ctrlz-linux.sh`, `echo '${hash}  ctrlz-linux.sh' | sha256sum -c -`]);
  });

  it("installs with --doh for DoH only and --trust-ca for a private root only", () => {
    expect(installCommand("dot", false)).toBe("sudo sh ctrlz-linux.sh install");
    expect(installCommand("doh", false)).toBe("sudo sh ctrlz-linux.sh install --doh");
    expect(installCommand("dot", true)).toBe("sudo sh ctrlz-linux.sh install --trust-ca");
    expect(installCommand("doh", true)).toBe("sudo sh ctrlz-linux.sh install --doh --trust-ca");
  });

  // Catches: a flag or a command renamed in the script and not on the page.
  it("uses only commands and flags the script reads", () => {
    for (const pattern of ["install:--doh)", "install:--trust-ca)", "install:--link-stub)", "install:--dry-run", "\n  status)", "\n  uninstall)", "\n  install)"]) {
      expect(script, pattern).toContain(pattern);
    }
    expect(STATUS_COMMAND).toBe("sudo sh ctrlz-linux.sh status");
    expect(REMOVE_COMMAND).toBe("sudo sh ctrlz-linux.sh uninstall");
  });

  it("takes each mode's code from a generator of the registry", () => {
    expect(LINUX_GENERATOR).toEqual({dot: "linux-dot", doh: "linux-doh"});
    for (const id of Object.values(LINUX_GENERATOR)) expect(GENERATOR_IDS).toContain(id);
  });

  it("is the Automatic Setup of Linux, and keeps its manual steps", () => {
    const linux = PLATFORMS.find((p) => p.id === "linux")!;
    expect(automaticOf(linux, "resolved")).toEqual({kind: "script"});
    for (const lang of ["fa", "en"] as const) expect(guide(lang).versions[0]!.steps.length).toBeGreaterThanOrEqual(4);
  });
});

describe("the words of the page, in both languages", () => {
  const strings = (value: unknown): string[] =>
    typeof value === "string" ? [value] : Array.isArray(value) ? value.flatMap(strings) : value && typeof value === "object" ? Object.values(value).flatMap(strings) : [];
  const shape = (value: unknown): unknown =>
    typeof value === "string" ? "" : Array.isArray(value) ? value.map(shape) : Object.fromEntries(Object.entries(value as object).map(([k, v]) => [k, shape(v)]));
  const changes = (t: ScriptText) => [...t.changes.items, t.changes.doh, t.changes.trustCa];

  it("has the same parts in both, none of them empty", () => {
    expect(shape(text("fa"))).toEqual(shape(text("en")));
    for (const lang of ["fa", "en"] as const) for (const s of strings(text(lang))) expect(s.trim()).not.toBe("");
    expect(changes(text("fa")).map((c) => c.files ?? [])).toEqual(changes(text("en")).map((c) => c.files ?? []));
  });

  // Catches: a command, an address or a hash typed into one language, where it would not follow the script or the panel's address.
  it("holds no address, URL, hash or command of its own", () => {
    for (const lang of ["fa", "en"] as const) {
      for (const s of strings(text(lang))) {
        expect(s, s).not.toMatch(/https?:\/\/|[0-9a-f]{32}|\b(?:\d{1,3}\.){3}\d{1,3}\b/i);
        expect(s, s).not.toMatch(/\bsudo\b|\bcurl -|sha256sum/);
      }
    }
  });

  // Catches: a file the page names that the script does not write (it was renamed, or never existed). The script builds each path from a
  // directory and a name, so both halves are looked for.
  it("names only files the script writes or changes", () => {
    const files = changes(text("en")).flatMap((c) => c.files ?? []);
    expect(files.length).toBeGreaterThan(0);
    for (const file of files) {
      const name = file.slice(file.lastIndexOf("/") + 1);
      const dir = file.slice(0, file.lastIndexOf("/"));
      expect(script, file).toContain(name);
      expect(script.includes(`$ROOT${file}`) || script.includes(`$ROOT${dir}`), file).toBe(true);
    }
  });

  it("names the flags it speaks of as the script spells them", () => {
    for (const lang of ["fa", "en"] as const) {
      for (const flag of strings(text(lang)).flatMap((s) => s.match(/--[a-z-]+/g) ?? [])) expect(script, flag).toContain(`:${flag}`);
    }
  });

  // T367-S1-2: a CA in the certificate store of the system can sign for any web site in some programs, so the script gives it to the DNS
  // client alone. Catches: a served script whose install puts it into the store again (by any tool of the store, or through the helper the
  // undo of an earlier build still uses), a list of changes without the folder or the drop-in, and words that say the computer trusts it.
  it("keeps the zone's CA out of the certificate store of the system, and says so", () => {
    const served = readFileSync(path.join(root, "apps/panel/public/ctrlz-linux.sh"), "utf8").replace(/\r\n/g, "\n");
    // ca_refresh is what takes an earlier build's entry out of the store; nothing else may name a tool of the store.
    const outsideRefresh = served.replace(/\nca_refresh\(\) \{\n[\s\S]*?\n\}\n/, "\n");
    expect(outsideRefresh).not.toBe(served);
    expect(outsideRefresh).not.toMatch(/update-ca-|trust anchor/);
    const start = served.indexOf("\ndo_install() {\n");
    const install = served.slice(start, served.indexOf("\n}\n", start));
    expect(start).toBeGreaterThan(-1);
    expect(install).toContain('"$CA_BUNDLE"'); // the slice is the install, so the next line reads something
    expect(install).not.toMatch(/\bca_refresh\b|record "A /);
    // The two paths the page names, as the script defines them: the test of the file names above would pass for another folder under /etc.
    expect(served).toContain('\nCA_DIR="$ROOT/etc/ctrlz-ca"\n');
    expect(served).toContain('\nTRUST_DROPIN="$ROOT/etc/systemd/system/systemd-resolved.service.d/zz-ctrlz.conf"\n');

    for (const lang of ["fa", "en"] as const) {
      expect(text(lang).changes.trustCa.files).toEqual(["/etc/ctrlz-ca", "/etc/systemd/system/systemd-resolved.service.d/zz-ctrlz.conf"]);
      for (const s of strings(text(lang))) expect(s, s).not.toMatch(/certificates this computer trusts|limited to the domain|گواهی‌های مورد اعتماد/);
    }
    for (const s of [text("en").run.privateCa, text("en").changes.trustCa.text]) expect(s).toContain("certificate store of the system is not changed");
    for (const s of [text("fa").run.privateCa, text("fa").changes.trustCa.text]) expect(s).toContain("انبار گواهی‌های سیستم تغییر نمی‌کند");
  });

  // T367-S2-1 and T367-C2-2, as the served script does them: the copy of the roots is written again before every start of the client, and
  // DoT with a private CA needs a mount where resolved may be a GnuTLS build. Catches: the page silent about either while the script does it,
  // or still saying it after the script stopped.
  it("says that the roots are copied again at each start, and where DoT with a private CA fails", () => {
    expect(script).toContain('\nCA_REFRESH="$CA_DIR/refresh-roots.sh"\n');
    expect(script).toContain('refresh_pre() { line "ExecStartPre=-+/bin/sh $CA_REFRESH"; }');
    expect(script).toContain('line "BindReadOnlyPaths=$CA_BUNDLE:$GNUTLS_ROOTS"');
    expect(text("en").changes.trustCa.text).toContain("again before every start of the DNS client");
    expect(text("fa").changes.trustCa.text).toContain("پیش از هر بار راه افتادن برنامهٔ DNS");
    expect(text("en").run.privateCa).toContain("does not work in some containers");
    expect(text("fa").run.privateCa).toContain("در بعضی کانتینرها کار نمی‌کند");
  });

  // A panel on its private certificate is refused by the two download tools. Catches: a language silent about it, or one whose way out is to
  // switch the certificate check off.
  it("says what to do when the download does not trust the panel, and never to switch the check off", () => {
    for (const words of ["do not turn that check off", "only the second line", "ctrlz-linux.sh"]) expect(text("en").download.certificate).toContain(words);
    for (const words of ["خاموش نکنید", "فقط خط دوم", "ctrlz-linux.sh"]) expect(text("fa").download.certificate).toContain(words);
    for (const lang of ["fa", "en"] as const) {
      for (const s of strings(guide(lang))) expect(s, s).not.toMatch(/--insecure|--no-check-certificate|(?<![\w-])-k(?![\w-])/);
    }
  });

  // A browser that was let past a warning brings the page, the file and its hash over one connection that nobody checked, so the hash line
  // cannot tell a stranger's file from ours. Catches: the browser's way offered in a language with no word of that, or with no way to check.
  it("says that the hash line proves nothing where the browser warned too, and whom to ask", () => {
    for (const words of ["browser also warned", "proves nothing by itself", "SHA-256 fingerprint", "your administrator", "do not run the script if they differ"]) {
      expect(text("en").download.certificate).toContain(words);
    }
    for (const words of ["مرورگر شما هم", "چیزی را ثابت نمی‌کند", "اثر انگشت", "مدیر سرویس", "اسکریپت را اجرا نکنید"]) {
      expect(text("fa").download.certificate).toContain(words);
    }
  });

  // The page shows no fingerprint. Catches: the script's printed one offered as if it proved something by itself, or `--dry-run` named as the
  // way to see it first while the dry run no longer prints it.
  it("says whom to compare the CA fingerprint with, and how to see it before anything is written", () => {
    for (const words of ["This page does not show it", "your administrator", "--dry-run"]) expect(text("en").run.privateCa).toContain(words);
    for (const words of ["این صفحه آن را نشان نمی‌دهد", "مدیر سرویس", "--dry-run"]) expect(text("fa").run.privateCa).toContain(words);
    const start = script.indexOf('\n  if [ "$DRY" = 1 ]; then\n');
    expect(start).toBeGreaterThan(-1);
    expect(script.slice(start, script.indexOf("\n  fi\n", start))).toContain('say "CA certificate sha256: $CA_FPR"');
  });

  // Catches: the warning that the code is a secret lost from a language, or the DoH one that does not name the token.
  it("says which code holds the token", () => {
    expect(text("en").code.secretDoh).toContain("token");
    expect(text("fa").code.secretDoh).toContain("توکن");
    expect(text("en").code.secretDot).not.toContain("token");
  });
});

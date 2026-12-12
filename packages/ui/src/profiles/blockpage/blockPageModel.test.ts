import {describe, expect, it} from "vitest";

import {draftOf, emptyDraft, logoFileProblem, pageProblems, sameDraft, writeBody} from "./blockPageModel.ts";

describe("the block page draft", () => {
  it("reads a stored page and shows the default page for none", () => {
    expect(draftOf(undefined)).toEqual(emptyDraft);
    expect(draftOf({unblock_mode: "custom", title: "T", unblock_url: "https://h.example/x", logo_asset_id: "a"})).toEqual({title: "T", message: "", logo: "a", mode: "custom", url: "https://h.example/x"});
  });

  it("sends only what is set, so that an empty member clears it", () => {
    expect(writeBody({...emptyDraft, title: "  ", message: ""})).toEqual({unblock_mode: "none"});
    expect(writeBody({title: " Blocked ", message: "Ask us", logo: "id", mode: "custom", url: " https://help.example.net/u "})).toEqual({
      unblock_mode: "custom",
      title: "Blocked",
      message: "Ask us",
      logo_asset_id: "id",
      unblock_url: "https://help.example.net/u",
    });
    // A link of another mode is not sent: the API refuses it.
    expect(writeBody({...emptyDraft, mode: "default", url: "https://h.example/"})).toEqual({unblock_mode: "default"});
  });

  it("checks the limits the API checks", () => {
    expect(pageProblems(emptyDraft)).toEqual({});
    expect(pageProblems({...emptyDraft, title: "x".repeat(121)}).title).toBe("title_long");
    expect(pageProblems({...emptyDraft, title: "a\nb"}).title).toBe("title_control");
    expect(pageProblems({...emptyDraft, message: "a\nb\tc"}).message).toBeUndefined();
    expect(pageProblems({...emptyDraft, message: "a\u0001b"}).message).toBe("message_control");
    expect(pageProblems({...emptyDraft, message: "x".repeat(2001)}).message).toBe("message_long");
    // 120 Persian letters with a half-space are 120 characters, not bytes.
    expect(pageProblems({...emptyDraft, title: "می\u200Cخواهم".repeat(10)}).title).toBeUndefined();
  });

  it("wants an https link for Custom and for nothing else", () => {
    const custom = {...emptyDraft, mode: "custom" as const};
    expect(pageProblems(custom).url).toBe("url_required");
    expect(pageProblems({...custom, url: "http://h.example/"}).url).toBe("url_https");
    expect(pageProblems({...custom, url: "javascript:alert(1)"}).url).toBe("url_https");
    expect(pageProblems({...custom, url: "https://user@h.example/"}).url).toBe("url_https");
    expect(pageProblems({...custom, url: "https://h.example/a b"}).url).toBe("url_https");
    expect(pageProblems({...custom, url: "https://help.example.net:8443/path?x=1"}).url).toBeUndefined();
    expect(pageProblems({...emptyDraft, mode: "default", url: "nonsense"}).url).toBeUndefined();
  });

  it("compares drafts without the link of a mode that has none", () => {
    expect(sameDraft(emptyDraft, {...emptyDraft, url: "https://x.example/"})).toBe(true);
    expect(sameDraft({...emptyDraft, mode: "custom", url: "a"}, {...emptyDraft, mode: "custom", url: "b"})).toBe(false);
  });

  it("compares the text as it is stored, trimmed, so that a saved page is not unsaved", () => {
    const stored = draftOf({unblock_mode: "custom", title: "Blocked", message: "Ask us", unblock_url: "https://h.example/x"});
    const typed = {...stored, title: "Blocked ", message: " Ask us\n", url: " https://h.example/x "};
    expect(writeBody(typed)).toEqual(writeBody(stored));
    expect(sameDraft(typed, stored)).toBe(true);
    expect(sameDraft({...typed, title: "Blocked now"}, stored)).toBe(false);
  });

  it("compares the text as it is sent, without the marks of a paste, so that a saved page is not unsaved", () => {
    const stored = draftOf({unblock_mode: "custom", title: "می\u200Cخواهید", message: "Ask us", unblock_url: "https://h.example/x"});
    const pasted = {...stored, title: "\u200Fمی\u200Cخواهید\u200E", message: "\u200FAsk us\u2066", url: "https://h.example/\u200Ex"};
    expect(writeBody(pasted)).toEqual(writeBody(stored));
    expect(sameDraft(pasted, stored)).toBe(true);
    expect(sameDraft({...pasted, title: "\u200Fمی\u200Cخواهید!"}, stored)).toBe(false);
  });

  it("refuses a file that is not an image of the three types or is too big, before any upload", () => {
    expect(logoFileProblem({type: "image/png", size: 100})).toBeNull();
    expect(logoFileProblem({type: "image/webp", size: 262_144})).toBeNull();
    expect(logoFileProblem({type: "image/gif", size: 100})).toBe("type");
    expect(logoFileProblem({type: "image/svg+xml", size: 100})).toBe("type");
    expect(logoFileProblem({type: "image/png", size: 262_145})).toBe("size");
  });
});

describe("what a paste carries that nobody sees", () => {
  it("is dropped from the body, the half-space of the title and the marks of the message are kept, and the link is cleaned", () => {
    const body = writeBody({title: "\u200fمی\u200cخواهید ", message: "\u200eسلام\u200f\nدنیا", logo: "", mode: "custom", url: " https://h.example/\u200eu "});
    expect(body).toEqual({unblock_mode: "custom", title: "می\u200cخواهید", message: "سلام\u200f\nدنیا", unblock_url: "https://h.example/u"});
    expect(pageProblems({...emptyDraft, mode: "custom", url: "https://h.example/\u200eu"})).toEqual({});
    expect(pageProblems({...emptyDraft, title: "\u200f".repeat(200) + "x"}).title).toBeUndefined();
  });
});

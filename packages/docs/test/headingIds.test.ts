import {describe, expect, it} from "vitest";

import remarkHeadingIds from "../remark/headingIds.mjs";

// The plugin works on the tree that MDX gives it: the escaped braces of the source have become plain text by then.
const heading = (...children: object[]) => ({type: "root", children: [{type: "heading", depth: 2, children}]});
const run = (tree: ReturnType<typeof heading>) => {
  remarkHeadingIds()(tree);
  return tree.children[0] as {children: {value?: string}[]; data?: {hProperties?: {id?: string}}};
};

describe("remark heading ids", () => {
  it("moves the id from the end of the text to the element, and trims the text", () => {
    const node = run(heading({type: "text", value: "Part one {#part-one}"}));
    expect(node.data?.hProperties?.id).toBe("part-one");
    expect(node.children).toEqual([{type: "text", value: "Part one"}]);
  });

  it("drops a text node that was only the id, and keeps the other children", () => {
    const node = run(heading({type: "strong", children: [{type: "text", value: "Bold"}]}, {type: "text", value: " {#bold}"}));
    expect(node.data?.hProperties?.id).toBe("bold");
    expect(node.children).toHaveLength(1);
  });

  it("leaves a heading with no id without one, so check-docs is the one that refuses it", () => {
    const node = run(heading({type: "text", value: "No id here"}));
    expect(node.data).toBeUndefined();
    expect(node.children).toEqual([{type: "text", value: "No id here"}]);
  });

  it("does not read an id from the middle of a heading", () => {
    const node = run(heading({type: "text", value: "A {#a} and more"}));
    expect(node.data).toBeUndefined();
  });

  it("reaches a heading inside other nodes", () => {
    const tree = {type: "root", children: [{type: "blockquote", children: [{type: "heading", depth: 2, children: [{type: "text", value: "In {#in}"}]}]}]};
    remarkHeadingIds()(tree);
    expect((tree.children[0]!.children[0] as {data?: {hProperties?: {id?: string}}}).data?.hProperties?.id).toBe("in");
  });
});

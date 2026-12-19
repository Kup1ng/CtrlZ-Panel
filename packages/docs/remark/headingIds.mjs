// A remark plugin: the explicit id at the end of a heading becomes the id of its element (p7 11.2, 11.6).
//
//   ## Title \{#the-id\}      the source: both braces escaped, since MDX reads a bare one as the start of an expression
//   <h2 id="the-id">Title</h2>
//
// An id is written, never made from the words of the title, so a Persian heading and its English twin have the same address and a link
// from another page survives a change of wording. A heading without one gets no id here, and check-docs refuses the page.
// No dependency: it walks the tree itself.
const ID = /[ \t]*\{#([A-Za-z0-9_-]+)\}$/;

function visit(node) {
  if (node.type === "heading") apply(node);
  if (Array.isArray(node.children)) for (const child of node.children) visit(child);
}

function apply(heading) {
  const last = heading.children[heading.children.length - 1];
  if (!last || last.type !== "text") return;
  const match = ID.exec(last.value);
  if (!match) return;
  last.value = last.value.slice(0, match.index);
  if (last.value === "") heading.children.pop();
  heading.data = {...heading.data, hProperties: {...heading.data?.hProperties, id: match[1]}};
}

export default function remarkHeadingIds() {
  return (tree) => visit(tree);
}

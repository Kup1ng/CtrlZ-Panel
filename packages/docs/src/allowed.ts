// The elements a page may write, as names: the components of `mdxComponents.tsx` and nothing else. A list of names with no import, so the
// check in tools/web-lint (Node, no bundler) can read it. A test keeps it equal to the keys that `DOC_COMPONENTS` maps with a capital letter.
export const ALLOWED_COMPONENTS = ["Note", "Warning", "Steps", "SetupSteps", "Values", "Code", "Tech", "Figure"] as const;
export type AllowedComponent = (typeof ALLOWED_COMPONENTS)[number];

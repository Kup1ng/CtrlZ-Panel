// A page of content/ is imported by its path (generated/pages.generated.ts), and @next/mdx compiles it to a component at build time. Neither
// @next/mdx nor @types/mdx declares the `.mdx` module, so tsc stopped at every import of a page (p7 A1 run 48969998195). The generated
// file references this one, so every program that reaches it, the apps' type check included, sees the declaration.
declare module "*.mdx" {
  import type {MDXComponents} from "mdx/types";
  import type {ReactNode} from "react";

  const Page: (props: {components?: MDXComponents}) => ReactNode;
  export default Page;
}

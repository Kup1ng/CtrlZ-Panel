import type {MDXComponents} from "mdx/types";
import {Tech} from "@ctrlz/ui/data/Tech.tsx";
import type {ReactNode} from "react";

import {Code, PreCode} from "./components/Code.tsx";
import {Note, Warning} from "./components/Callout.tsx";
import {DocLink} from "./components/DocLink.tsx";
import {Figure} from "./components/Figure.tsx";
import {SetupSteps} from "./components/SetupSteps.tsx";
import {Steps} from "./components/Steps.tsx";
import {Values} from "./components/Values.tsx";

// The components a page may use (p7 11.2), and the mapping of the Markdown elements. `tools/web-lint/check-docs` reads `ALLOWED_COMPONENTS`
// from `./allowed.ts` and refuses any other element, so a page cannot reach for a component that is not drawn here.
//
// The level-one heading is the title of the page and the shell draws it as the page header, so the heading in the text is not drawn a second time.

export const DOC_COMPONENTS = {
  Note,
  Warning,
  Steps,
  SetupSteps,
  Values,
  Code,
  Tech,
  Figure,
  a: DocLink,
  pre: PreCode,
  h1: () => null,
  table: ({children}: {children?: ReactNode}) => (
    // A table that scrolls sideways takes the keyboard, or its far columns are out of reach (axe scrollable-region-focusable).
    // eslint-disable-next-line jsx-a11y/no-noninteractive-tabindex
    <div tabIndex={0} role="group" className="my-4 overflow-x-auto focus-visible:outline-2 focus-visible:outline-offset-1 focus-visible:outline-focus">
      <table className="w-full text-start text-sm [&_td]:p-2 [&_td]:align-top [&_th]:p-2 [&_th]:text-start [&_tr]:border-b [&_tr]:border-separator">{children}</table>
    </div>
  ),
} satisfies MDXComponents;

/** The function `@next/mdx` looks for in `mdx-components.tsx` of an app. */
export function useMDXComponents(components?: MDXComponents): MDXComponents {
  return {...DOC_COMPONENTS, ...components};
}

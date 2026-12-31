import {Link} from "@ctrlz/i18n/navigation.ts";
import type {AnchorHTMLAttributes} from "react";

// A link in a page (p7 11.2). check-docs lets through only a place on the same page (`#id`) or a path of the app (`/docs/guide/x#id`), so
// nothing here leaves the origin. The path goes through the app's own Link, which puts the language in front of it.

export function DocLink({href, children, ...rest}: AnchorHTMLAttributes<HTMLAnchorElement>) {
  if (!href || href.startsWith("#")) {
    return (
      <a href={href} {...rest}>
        {children}
      </a>
    );
  }
  return (
    <Link href={href} {...rest}>
      {children}
    </Link>
  );
}

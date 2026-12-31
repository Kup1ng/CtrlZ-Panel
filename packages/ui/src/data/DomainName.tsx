import {splitDomain} from "./domainParts.ts";
import {Tech} from "./Tech.tsx";

// A domain name where a person allows or trusts it. Its end is never cut off (domainParts.ts): `text-overflow` and `truncate` remove the right
// of a left-to-right name, which is the part that says whose it is, so these two never use them that way. Server-safe, like `Tech`.

/**
 * The whole name, wrapped wherever it has to be, with the registrable end drawn strongly. The end is one box, so it moves to a line of its own
 * instead of being split after a hyphen, which would leave `khanacademy.org` alone on a line of `evil-khanacademy.org`.
 * `cut` says that the start of the name was left out.
 */
export function DomainName({name, cut = false, className}: {name: string; cut?: boolean; className?: string}) {
  const {head, end} = splitDomain(name);
  return (
    <Tech className={["[overflow-wrap:anywhere]", className ?? ""].filter(Boolean).join(" ")}>
      {cut ? <span className="text-muted">….</span> : null}
      {head ? (
        <>
          <span className="text-muted">{head}</span>
          <wbr />
        </>
      ) : null}
      <span className="inline-block max-w-full font-semibold" data-name-end="">
        {end}
      </span>
    </Tech>
  );
}

/**
 * One line, for a list whose rows have a fixed height: what does not fit is taken from the START. The box runs right to left, which puts the
 * ellipsis on the left in both languages, and the name stays left to right in its own isolate. It is as wide as its text, so it sits at the
 * start of its cell like any other text. The whole name stays in the document for a screen reader.
 */
export function DomainEnd({name, className}: {name: string; className?: string}) {
  return (
    <span dir="rtl" title={name} className={["inline-block max-w-full truncate align-bottom", className ?? ""].filter(Boolean).join(" ")}>
      <Tech>{name}</Tech>
    </span>
  );
}

// HeroUI's `.button` is one line: `nowrap`, a fixed height and `w-fit`. Its narrowest width is then its whole label, so a long label runs out
// of a phone's column (360 px leaves a card or a dialog about 260 to 280 px). In the shell that is a sideways scroll of the main column, which
// a check of the document's width does not see. These classes, on a `Button` or with `buttonVariants`, let the label go to more lines; a
// label that fits keeps the height it had (`--control-h`, radius.generated.css). Utilities beat HeroUI's component layer. The padding is `py-1` and
// no more: from 640 px an icon takes 25.5 px (17 and 4.25 above and below), and a small button from 768 px is 34 px, which leaves 4.25 px each side.
export const WRAPPING_BUTTON = "h-auto md:h-auto min-h-(--control-h) max-w-full py-1 text-center whitespace-normal";

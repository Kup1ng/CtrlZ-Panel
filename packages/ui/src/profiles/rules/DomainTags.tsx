"use client";

import {Button, Description, Input, Label, TextField} from "@heroui/react";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {DomainName} from "../../data/DomainName.tsx";
import {Tech} from "../../data/Tech.tsx";
import {stripInvisible} from "../../forms/invisible.ts";
import {addTags, MAX_PATTERNS, splitTokens} from "./rulesModel.ts";
import {checkToken} from "./rulesToken.ts";

// The domain tags of the rule dialog (spec p2 9.6, WF "Rules", T-180): one rule is made for each tag. A name is typed and ended with Enter, a
// space or a comma, or pasted as a list (any of them splits it). A name is made right as it is committed (`checkToken`: digits in ASCII, a pasted
// address cut to its host, lower case) and one that cannot be a name stays in the box with the reason under it, before Add (FE-08). The server is
// still the judge of what is left, when the form is sent: the API's word for each refused tag (`errors[index]`) is shown under the tags, with the tag's name in it, since a field error that
// named only a position would send the person counting.

// The hint in the empty box. A reserved example name, the same in both languages, so it is a value and not a message.
const EXAMPLE_DOMAIN = "example.com";

export type DomainTagsProps = {
  tags: readonly string[];
  onChange: (tags: string[]) => void;
  /** The server's word for a tag, by its index in `tags`. */
  errors?: ReadonlyMap<number, string>;
  isDisabled?: boolean;
  /** `1` for an edit: the one rule has one name. */
  max?: number;
  /** The text typed and not yet made a tag. The dialog keeps it, so Add sends it too. */
  pending: string;
  onPending: (text: string) => void;
  /** A number the dialog raises to have the box commit what it holds now, so the reason of a refused name shows when Add is pressed. */
  reveal?: number;
};

export function DomainTags({tags, onChange, errors, isDisabled = false, max = MAX_PATTERNS, pending: text, onPending: setText, reveal = 0}: DomainTagsProps) {
  const t = useTranslations("rules");
  const format = useAppFormat();
  const [note, setNote] = useState<string | null>(null);
  // The names the last commit refused, each with its reason; they stay in the box so the person can mend them.
  const [refused, setRefused] = useState<{token: string; reason: "ip" | "invalid"}[]>([]);

  const commit = (typed: string) => {
    // A name has no invisible character; one that came with a paste is dropped before the name is made.
    const value = stripInvisible(typed);
    if (value.trim() === "") {
      setText("");
      setRefused([]);
      return;
    }
    const good: string[] = [];
    const bad: {token: string; reason: "ip" | "invalid"}[] = [];
    for (const token of splitTokens(value)) {
      const checked = checkToken(token);
      if (checked.ok) good.push(checked.value);
      else bad.push({token, reason: checked.reason});
    }
    // One name (an edit) is replaced by the new one; several are added.
    const result = max === 1 ? {tags: [good[0] ?? ""].filter(Boolean), added: 1, duplicates: 0, over: Math.max(0, good.length - 1)} : addTags(tags, good.join(" "), max);
    // An edit whose only text was refused keeps the name it had.
    if (good.length > 0 || bad.length === 0) onChange(result.tags);
    // The refused ones go back into the box, joined by commas so that typing beside them does not split them again at once.
    setText(bad.map((b) => b.token).join(","));
    setRefused(bad);
    setNote(result.over > 0 ? t("dialog.tagsOver", {count: result.over, max: format.number(max)}) : result.duplicates > 0 ? t("dialog.tagsDuplicate", {count: result.duplicates}) : null);
  };

  const seenReveal = useRef(reveal);
  useEffect(() => {
    if (reveal === seenReveal.current) return;
    seenReveal.current = reveal;
    commit(text);
  });

  const failed = [...(errors?.entries() ?? [])].filter(([index]) => tags[index] !== undefined);

  return (
    <div className="flex flex-col gap-2">
      <TextField
        value={text}
        onChange={(value) => {
          setRefused([]);
          // A space, a comma or a line break ends a tag, so a pasted list becomes tags at once.
          if (/[\s,;،؛]$/u.test(value) || /[\s]/u.test(value.trim())) commit(value);
          else setText(value);
        }}
        isDisabled={isDisabled}
        aria-label={t("dialog.domains")}
      >
        <Label>{t("dialog.domains")}</Label>
        <div className="flex items-center gap-2">
          <Input
            dir="ltr"
            autoComplete="off"
            spellCheck={false}
            autoCapitalize="none"
            className="min-w-0 flex-1"
            placeholder={EXAMPLE_DOMAIN}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                // Enter adds the tag; the form is sent by its own button.
                event.preventDefault();
                commit(text);
              }
            }}
            onBlur={() => commit(text)}
          />
          <Button variant="secondary" isDisabled={isDisabled || text.trim() === ""} onPress={() => commit(text)}>
            {t("dialog.addTag")}
          </Button>
        </div>
        <Description>{max === 1 ? t("dialog.domainHelpOne") : t("dialog.domainHelp")}</Description>
      </TextField>
      {tags.length > 0 ? (
        <ul aria-label={t("dialog.tagsLabel")} className="flex max-h-40 flex-wrap gap-1.5 overflow-auto">
          {tags.map((tag, index) => {
            const bad = errors?.has(index) ?? false;
            return (
              <li
                key={tag}
                data-invalid={bad || undefined}
                className="bg-default data-[invalid]:border-danger flex min-w-0 max-w-full items-center gap-1 rounded-(--radius) border border-transparent ps-3 pe-1 text-sm"
              >
                {bad ? <Icon name="warning" className="size-3.5 shrink-0 text-(--danger-text)" /> : null}
                {/* What Add will allow or block, so the whole name is here: a long one takes more lines. */}
                <span className="min-w-0 py-1">
                  <DomainName name={tag} />
                </span>
                <Button isIconOnly size="sm" variant="ghost" isDisabled={isDisabled} aria-label={t("dialog.removeTag", {pattern: tag})} onPress={() => onChange(tags.filter((_, i) => i !== index))}>
                  <Icon name="close" className="size-3.5" />
                </Button>
              </li>
            );
          })}
        </ul>
      ) : null}
      <p className="text-muted text-xs" aria-live="polite">
        {t("dialog.tagCount", {count: format.number(tags.length), max: format.number(max)})}
        {note ? ` ${note}` : ""}
      </p>
      {refused.length > 0 ? (
        <ul className="flex flex-col gap-0.5 text-xs text-(--danger-text)" role="alert" data-testid="refused-tags">
          {refused.map((r) => (
            <li key={r.token}>
              <Tech>{r.token}</Tech>: {r.reason === "ip" ? t("dialog.tagIp") : t("dialog.tagInvalid")}
            </li>
          ))}
        </ul>
      ) : null}
      {failed.length > 0 ? (
        <ul className="flex flex-col gap-0.5 text-xs text-(--danger-text)" role="alert">
          {failed.map(([index, message]) => (
            <li key={index}>
              <Tech>{tags[index]}</Tech>: {message}
            </li>
          ))}
        </ul>
      ) : null}
    </div>
  );
}

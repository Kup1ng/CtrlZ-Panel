"use client";

import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Checkbox, Chip, Description, FieldError, Input, Label, TextArea, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {NO_MANAGER} from "../../forms/noAutofill.ts";
import {jsonErrorInBox} from "./jsonError.ts";
import {locationDraftError, STATE_LOOK, type LocationDraft, type StateKey} from "./xrayParts.ts";

// The fields the Xray dialogs share (p4b-proxy 14.1): the text of an exit's JSON, a location, the list of unknown keys to accept, and the word
// that says a config's state. A fragment is the credential of an exit, so its field is a textarea that no password manager, spelling service
// or writing assistant reads (the attributes of the certificate fields), and it lives in the state of the dialog that owns it and nowhere else.

/** The raw JSON of an exit, left to right, in monospace, with the line and column of a syntax error under it. */
export function JsonField({
  name,
  label,
  description,
  value,
  onChange,
  error,
  isDisabled,
  rows = 12,
  testId,
  plain = false,
}: {
  name: string;
  label: string;
  description?: string;
  value: string;
  onChange: (value: string) => void;
  error?: string;
  isDisabled?: boolean;
  rows?: number;
  testId?: string;
  /** The text is not JSON (a paste of share links): no line and column are asked of it. */
  plain?: boolean;
}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const at = plain || value.trim() === "" ? undefined : jsonErrorInBox(value);
  // A plain {line} in a message is written as it is, so the digits of the page's language are made here (Persian digits in fa).
  const message = error ?? (at ? t("xray.editor.jsonError", {line: format.number(at.line, {useGrouping: false}), column: format.number(at.column, {useGrouping: false})}) : undefined);
  return (
    <TextField name={name} variant="secondary" fullWidth autoComplete="off" isDisabled={isDisabled} isInvalid={message !== undefined} value={value} onChange={onChange}>
      <Label>{label}</Label>
      <TextArea
        rows={rows}
        dir="ltr"
        spellCheck={false}
        autoCapitalize="none"
        autoCorrect="off"
        wrap="off"
        className="resize-y text-start font-mono text-xs"
        data-testid={testId}
        {...NO_MANAGER}
      />
      {description ? <Description>{description}</Description> : null}
      <FieldError>{message}</FieldError>
    </TextField>
  );
}

/** A country (two letters, or empty), its city, or a label in place of a country. The server judges the country against ISO 3166. */
export function LocationFields({
  value,
  onChange,
  isDisabled,
  compact = false,
  idPrefix,
}: {
  value: LocationDraft;
  onChange: (next: LocationDraft) => void;
  isDisabled?: boolean;
  /** Smaller labels for a row of a list (the candidates of an import). */
  compact?: boolean;
  idPrefix: string;
}) {
  const t = useTranslations("nodes");
  const wrong = locationDraftError(value);
  const prefix = compact ? "xray.import.candidate" : "xray.editor";
  const countryMessage = wrong === "country" ? t("xray.editor.locationInvalid") : undefined;
  const labelMessage = wrong === "label" ? t("xray.editor.locationInvalid") : undefined;
  const hasCountry = value.country.trim() !== "";
  return (
    <div className="grid gap-3 sm:grid-cols-3" data-testid={`${idPrefix}-location`}>
      <TextField name={`${idPrefix}-country`} variant="secondary" fullWidth autoComplete="off" isDisabled={isDisabled} isInvalid={countryMessage !== undefined} value={value.country} onChange={(country) => onChange({...value, country: country.toUpperCase().slice(0, 2)})}>
        <Label>{t(`${prefix}.country`)}</Label>
        <Input dir="ltr" maxLength={2} inputMode="text" autoCapitalize="characters" className="text-start uppercase" />
        <Description>{t(compact ? "xray.import.candidate.countryHint" : "xray.editor.countryHint")}</Description>
        <FieldError>{countryMessage}</FieldError>
      </TextField>
      <TextField name={`${idPrefix}-city`} variant="secondary" fullWidth autoComplete="off" isDisabled={isDisabled || !hasCountry} value={value.city} onChange={(city) => onChange({...value, city})}>
        <Label>{t(`${prefix}.city`)}</Label>
        <Input maxLength={64} />
      </TextField>
      <TextField name={`${idPrefix}-label`} variant="secondary" fullWidth autoComplete="off" isDisabled={isDisabled || hasCountry} isInvalid={labelMessage !== undefined} value={value.label} onChange={(label) => onChange({...value, label})}>
        <Label>{t(`${prefix}.label`)}</Label>
        <Input maxLength={64} />
        <FieldError>{labelMessage}</FieldError>
      </TextField>
    </div>
  );
}

/**
 * The unknown keys of a fragment, each with its own check box (7.3, D11): a key that Ctrl Z does not know passes only when its exact path is
 * accepted, and what accepting is worth is said once under the list.
 */
export function UnknownKeys({
  warnings,
  accepted,
  onToggle,
  isDisabled,
  title,
}: {
  warnings: readonly {path: string; msg: string}[];
  accepted: ReadonlySet<string>;
  onToggle: (path: string, on: boolean) => void;
  isDisabled?: boolean;
  title?: string;
}) {
  const t = useTranslations("nodes");
  if (warnings.length === 0) return null;
  return (
    <fieldset className="flex flex-col gap-2 rounded-(--radius-box) border border-(--warning) p-3" data-testid="unknown-keys">
      <legend className="px-1 text-sm font-medium">{title ?? t("xray.import.candidate.unknownTitle")}</legend>
      {warnings.map((w) => (
        <Checkbox key={w.path} name="accept_unknown" value={w.path} isSelected={accepted.has(w.path)} isDisabled={isDisabled} onChange={(on) => onToggle(w.path, on)}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            <span className="flex min-w-0 flex-col">
              <span className="sr-only">{t("xray.import.candidate.pathLabel", {path: w.path})}</span>
              <Tech className="text-xs [overflow-wrap:anywhere]">{w.path}</Tech>
              <span className="text-muted text-xs" lang="en" dir="ltr">{w.msg.split(";")[0]}</span>
            </span>
          </Checkbox.Content>
        </Checkbox>
      ))}
      <p className="text-muted text-xs">{t("xray.import.candidate.unknownNote")}</p>
    </fieldset>
  );
}

/** A config's state as a word with an icon, so the colour is never the only thing that says it. */
export function StateChip({state}: {state: StateKey}) {
  const t = useTranslations("nodes");
  const look = STATE_LOOK[state];
  return (
    <Chip size="sm" variant="soft" color={look.color} data-state={state}>
      <Icon name={look.icon} className="size-3.5" />
      <Chip.Label>{t(`xray.locations.state.${state}`)}</Chip.Label>
    </Chip>
  );
}

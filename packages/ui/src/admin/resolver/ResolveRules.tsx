"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Switch} from "@heroui/react";
import {useTranslations} from "next-intl";

import {IpField} from "../nodes/IpField.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {ReorderControls, useReorder} from "./ReorderControls.tsx";
import type {FormFields} from "./ResolveGroups.tsx";
import {canAddRule, groupNames, MATCH_TYPES, moveItem, newRule, type Draft, type RuleDraft} from "./resolveParts.ts";

// p4b-proxy 8.1 and 8.2: the rules of hybrid mode, in the order the node tries them, and the final default that takes what no rule took.
// The final default is the last rule of the document and cannot move, so the page keeps it apart from the list that can.

const PLACEHOLDER = {domain: "example.org", suffix: "example.org", geosite: "geosite:ir", qtype: "AAAA", tld: "com"} as const;

export function ResolveRules({draft, edit, form, isDisabled, active}: {draft: Draft; edit: (next: Draft) => void; form: FormFields; isDisabled: boolean; active: boolean}) {
  const t = useTranslations("nodes");
  const final = draft.rules.find((r) => r.final);
  const ordinary = draft.rules.filter((r) => !r.final);
  const names = groupNames(draft);
  const write = (rules: RuleDraft[], last: RuleDraft | undefined) => edit({...draft, rules: last ? [...rules, last] : rules});
  const move = (from: number, to: number) => write(moveItem(ordinary, from, to), final);
  const reorder = useReorder(move);
  const groupOptions = names.map((n) => ({id: n, textValue: n, label: n}));
  const noGroup = names.length === 0;
  const finalIndex = draft.rules.length - 1;
  return (
    <section className="flex flex-col gap-4" aria-labelledby="resolve-rules-title" data-testid="resolve-rules" data-active={active}>
      <div className="flex flex-col gap-1">
        <h3 id="resolve-rules-title" className="text-sm font-medium">
          {t("node.resolve.rules.title")}
        </h3>
        <p className="text-muted text-xs">{active ? t("node.resolve.rules.text") : t("node.resolve.rules.unused")}</p>
        {form.fieldMessage("rules") ? (
          <p className="text-xs text-(--danger-text)" role="alert">
            {form.fieldMessage("rules")}
          </p>
        ) : null}
      </div>
      {ordinary.length === 0 ? <p className="text-muted text-sm">{t("node.resolve.rules.empty")}</p> : null}
      <ol className="flex flex-col gap-3">
        {ordinary.map((r, i) => {
          const base = `rules/${i}`;
          const label = t("node.resolve.rules.rowName", {n: i + 1});
          const set = (next: RuleDraft) => write(ordinary.map((x, xi) => (xi === i ? next : x)), final);
          return (
            <li key={r.key} {...reorder.rowProps(i)} className="data-[drop-target=true]:outline-accent data-[dragging=true]:opacity-60 data-[drop-target=true]:outline-2" data-testid={`resolve-rule-${i}`}>
              <div className="bg-surface-secondary flex flex-col gap-3 rounded-(--radius-box) p-3">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-sm font-medium">{label}</span>
                  <div className="flex items-center gap-1">
                    <ReorderControls index={i} count={ordinary.length} label={label} reorder={reorder} onMove={move} isDisabled={isDisabled} />
                    <Button isIconOnly variant="ghost" size="sm" isDisabled={isDisabled} aria-label={t("node.resolve.rules.remove", {name: label})} onPress={() => write(ordinary.filter((_, xi) => xi !== i), final)}>
                      <Icon name="trash" className="size-4" />
                    </Button>
                  </div>
                </div>
                <div className="grid gap-3 sm:grid-cols-3">
                  <FieldSelect
                    name={`${base}/match_type`}
                    label={t("node.resolve.rules.matchType")}
                    value={r.match_type}
                    isDisabled={isDisabled}
                    options={MATCH_TYPES.map((m) => ({id: m, textValue: t(`node.resolve.rules.types.${m}`), label: t(`node.resolve.rules.types.${m}`)}))}
                    onChange={(match_type) => set({...r, match_type: match_type as RuleDraft["match_type"]})}
                  />
                  <IpField
                    name={`${base}/match_value`}
                    label={t("node.resolve.rules.matchValue")}
                    description={t(`node.resolve.rules.hints.${r.match_type}`)}
                    placeholder={PLACEHOLDER[r.match_type]}
                    value={r.match_value}
                    isDisabled={isDisabled}
                    error={form.fieldMessage(`${base}/match_value`)}
                    onChange={(match_value) => {
                      set({...r, match_value});
                      form.clearField(`${base}/match_value`);
                    }}
                  />
                  <FieldSelect
                    name={`${base}/group`}
                    label={t("node.resolve.rules.group")}
                    placeholder={t("node.resolve.rules.pickGroup")}
                    value={names.includes(r.group) ? r.group : null}
                    isDisabled={isDisabled || noGroup}
                    options={groupOptions}
                    {...(form.fieldMessage(`${base}/group`) ? {error: form.fieldMessage(`${base}/group`) as string} : {})}
                    onChange={(group) => {
                      set({...r, group});
                      form.clearField(`${base}/group`);
                    }}
                  />
                </div>
              </div>
            </li>
          );
        })}
      </ol>
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="tertiary" size="sm" isDisabled={isDisabled || noGroup || !canAddRule(draft)} onPress={() => write([...ordinary, newRule(names[0] ?? "")], final)} data-testid="resolve-add-rule">
          <Icon name="plus" className="size-4" />
          {t("node.resolve.rules.add")}
        </Button>
        {noGroup ? <span className="text-muted text-xs">{t("node.resolve.rules.needsGroup")}</span> : null}
        {!canAddRule(draft) ? <span className="text-muted text-xs">{t("node.resolve.rules.full")}</span> : null}
      </div>
      <div className="border-separator flex flex-col gap-3 rounded-(--radius-box) border p-4" data-testid="resolve-final">
        <Switch
          isSelected={final !== undefined}
          isDisabled={isDisabled || (final === undefined && noGroup)}
          onChange={(on) => write(ordinary, on ? {key: newRule().key, final: true, match_type: "suffix", match_value: "", group: names[0] ?? ""} : undefined)}
        >
          <Switch.Content>
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
            <span className="text-sm font-medium">{t("node.resolve.rules.final.title")}</span>
          </Switch.Content>
        </Switch>
        <p className="text-muted text-xs">{t("node.resolve.rules.final.text")}</p>
        {final ? (
          <FieldSelect
            name={`rules/${finalIndex}/group`}
            label={t("node.resolve.rules.group")}
            placeholder={t("node.resolve.rules.pickGroup")}
            value={names.includes(final.group) ? final.group : null}
            isDisabled={isDisabled}
            options={groupOptions}
            {...(form.fieldMessage(`rules/${finalIndex}/group`) ? {error: form.fieldMessage(`rules/${finalIndex}/group`) as string} : {})}
            onChange={(group) => {
              write(ordinary, {...final, group});
              form.clearField(`rules/${finalIndex}/group`);
            }}
          />
        ) : null}
      </div>
    </section>
  );
}

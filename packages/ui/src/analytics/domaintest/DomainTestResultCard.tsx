"use client";

import type {DomainTestResult} from "@ctrlz/api-client/hooks/domainTests.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import type {GeneralIconName} from "@ctrlz/icons/hugeicons.ts";
import {Button, Card, Chip, Separator} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {
  categoryGroup,
  decidingStep,
  detailKey,
  headerFlags,
  knownFlags,
  latencyMs,
  rcodeName,
  rcodeTextKey,
  reasonKind,
  refKind,
} from "./domainTestModel.ts";

// The result card of Domain Test (spec p5 10.3): what the node decided and why, the answer it built, and the trace of the levels it went
// through with the one that decided. Every state is a word as well as a mark, never colour alone. The API names nothing, so the profile is
// the one thing this card is given to word the reason with.

const ACTION: Record<DomainTestResult["action"], {icon: GeneralIconName; tone: string}> = {
  none: {icon: "info", tone: "text-muted"},
  block: {icon: "close", tone: "text-(--danger-text)"},
  bypass: {icon: "check", tone: "text-(--success-text)"},
  redirect: {icon: "globe", tone: ""},
};

export type DomainTestResultCardProps = {
  domain: string;
  qtype: "A" | "AAAA";
  result: DomainTestResult;
  /** The name of the profile that decided, once it is known. */
  profileName: string | undefined;
  /** The Endpoint has a second profile, so a step names the slot it ran in. */
  hasSecondProfile: boolean;
  /** Present when the action is Block and the profile is known: opens P2's rule dialog on this name. */
  onCreateBypass: (() => void) | undefined;
  /** Present when the action is Block or Bypass. */
  onReport: (() => void) | undefined;
};

export function DomainTestResultCard({domain, qtype, result, profileName, hasSecondProfile, onCreateBypass, onReport}: DomainTestResultCardProps) {
  const t = useTranslations("analytics");
  const f = useAppFormat();
  const action = ACTION[result.action];
  const reason = reasonKind(result);
  const ref = refKind(result.decision_ref);
  const deciding = decidingStep(result.trace, result.stage);
  const rcode = rcodeName(result.rcode);
  const header = headerFlags(result);
  const flags = knownFlags(result.flags);
  const group = categoryGroup(result.traffic_cat);
  const ms = latencyMs(result.latency_us);

  return (
    <Card
      className="gap-5 p-4 transition-[opacity,translate] duration-200 starting:translate-y-1 starting:opacity-0 motion-reduce:transition-none sm:p-5"
      data-testid="domain-test-result"
      data-action={result.action}
    >
      <header className="flex flex-wrap items-start justify-between gap-x-4 gap-y-2">
        <div className="flex min-w-0 items-center gap-3">
          <span aria-hidden="true" className="tile-11 bg-default text-foreground grid size-11 shrink-0 place-items-center text-xl">
            <Icon name={action.icon} className={["size-5", action.tone].filter(Boolean).join(" ")} />
          </span>
          <div className="flex min-w-0 flex-col gap-0.5">
            <h2 className={["text-lg font-semibold", action.tone].filter(Boolean).join(" ")} data-testid="domain-test-action">
              {t(`domainTest.result.action.${result.action}`)}
            </h2>
            <p className="text-muted flex min-w-0 flex-wrap items-center gap-x-2 text-sm">
              <Tech className="break-all">{domain}</Tech>
              <Tech className="text-xs">{qtype}</Tech>
            </p>
          </div>
        </div>
        {ms > 0 ? <p className="text-muted text-xs tabular-nums">{t("domainTest.result.latency", {ms: f.number(ms, {maximumFractionDigits: 1})})}</p> : null}
      </header>

      <section aria-labelledby="dt-reason" className="flex flex-col gap-1">
        <h3 id="dt-reason" className="text-muted text-xs font-medium">
          {t("domainTest.result.reason")}
        </h3>
        <p className="text-sm" data-testid="domain-test-reason">
          {t(`domainTest.result.reasonText.${reason}`, {profile: profileName ?? t("domainTest.result.thisProfile")})}
        </p>
        {ref !== "none" ? (
          <p className="text-muted text-xs">
            {t("domainTest.result.reference")}: <Tech className="break-all">{result.decision_ref}</Tech>
          </p>
        ) : null}
      </section>

      <Separator />

      <dl className="grid grid-cols-1 gap-x-4 gap-y-3 text-sm sm:grid-cols-[9rem_1fr]">
        <Fact label={t("domainTest.result.rcode")}>
          <span className="flex flex-wrap items-center gap-x-2">
            {rcode ? <Tech>{rcode}</Tech> : <Tech>{String(result.rcode)}</Tech>}
            <span className="text-muted">{t(`domainTest.result.rcodeText.${rcodeTextKey(result.rcode)}`)}</span>
          </span>
        </Fact>
        <Fact label={t("domainTest.result.flags")}>
          {header.length === 0 && flags.length === 0 ? (
            <span className="text-muted">{t("domainTest.result.flagsNone")}</span>
          ) : (
            <ul className="flex flex-wrap gap-1.5" data-testid="domain-test-flags">
              {header.map((k) => (
                <li key={k}>
                  <Chip size="sm" variant="soft">
                    <Tech className="text-xs">{k.toUpperCase()}</Tech>
                    <span>{t(`domainTest.result.header.${k}`)}</span>
                  </Chip>
                </li>
              ))}
              {flags.map((k) => (
                <li key={k}>
                  <Chip size="sm" variant="soft">
                    {t(`domainTest.result.flag.${k}`)}
                  </Chip>
                </li>
              ))}
            </ul>
          )}
        </Fact>
        <Fact label={t("domainTest.result.category")}>{t(`domainTest.result.categoryText.${group}`, {n: f.number(result.traffic_cat)})}</Fact>
        {result.location > 0 ? <Fact label={t("domainTest.result.location")}>{t("domainTest.result.locationText", {n: f.number(result.location)})}</Fact> : null}
      </dl>

      <Separator />

      <section aria-labelledby="dt-answers" className="flex flex-col gap-2">
        <h3 id="dt-answers" className="text-sm font-semibold">
          {t("domainTest.result.answers")}
        </h3>
        {result.answers.length === 0 ? (
          <p className="text-muted text-sm">{t("domainTest.result.answersNone")}</p>
        ) : (
          <ul className="flex flex-col gap-1.5" data-testid="domain-test-answers">
            {result.answers.map((a, i) => (
              <li key={`${i}-${a.type}-${a.data}`} className="bg-surface-secondary flex flex-wrap items-baseline gap-x-3 gap-y-0.5 rounded-(--radius-box) px-3 py-2 text-sm">
                <span className="text-muted text-xs">
                  <span className="sr-only">{t("domainTest.result.answerType")} </span>
                  <Tech>{a.type}</Tech>
                </span>
                <span className="text-muted text-xs tabular-nums">
                  {t("domainTest.result.answerTtl")} {f.number(a.ttl)}
                </span>
                <span className="sr-only">{t("domainTest.result.answerData")}</span>
                <Tech className="min-w-0 break-all">{a.data}</Tech>
              </li>
            ))}
          </ul>
        )}
      </section>

      <Separator />

      <section aria-labelledby="dt-trace" className="flex flex-col gap-2">
        <div className="flex flex-col gap-0.5">
          <h3 id="dt-trace" className="text-sm font-semibold">
            {t("domainTest.result.trace")}
          </h3>
          <p className="text-muted text-xs">{t("domainTest.result.traceHint")}</p>
        </div>
        <ol className="flex flex-col gap-1.5" data-testid="domain-test-trace">
          {result.trace.map((step, i) => {
            const key = detailKey(step.detail, step.hit);
            const decided = i === deciding;
            return (
              <li
                key={`${i}-${step.level}-${step.stage}`}
                data-hit={step.hit}
                data-decided={decided || undefined}
                className={["flex flex-wrap items-center gap-x-3 gap-y-1 rounded-(--radius-box) border px-3 py-2 text-sm", decided ? "border-accent bg-accent/10" : "border-separator"].join(" ")}
              >
                <span className="flex min-w-0 items-center gap-1.5 font-medium">
                  {step.level === 0 ? t("domainTest.result.levelCname") : t("domainTest.result.level", {n: f.number(step.level)})}
                  <span className="text-muted font-normal">· {t(`domainTest.result.stage.${step.stage}`)}</span>
                  {hasSecondProfile && step.slot > 0 ? <span className="text-muted font-normal">· {t("domainTest.result.profileSlot", {n: f.number(step.slot)})}</span> : null}
                </span>
                <span className={["flex items-center gap-1 text-xs", step.hit ? "text-(--success-text)" : "text-muted"].join(" ")}>
                  <Icon name={step.hit ? "check" : "close"} className="size-3.5" />
                  {step.hit ? t("domainTest.result.hit") : t("domainTest.result.miss")}
                </span>
                {decided ? (
                  <Chip size="sm" color="accent" variant="soft">
                    {t("domainTest.result.decided")}
                  </Chip>
                ) : null}
                <span className="text-muted basis-full text-xs">{key ? t(`domainTest.result.detail.${key}`) : <Tech>{step.detail}</Tech>}</span>
              </li>
            );
          })}
        </ol>
      </section>

      <p className="text-muted flex flex-wrap items-center gap-x-3 text-xs tabular-nums" aria-label={t("domainTest.result.versions")} data-testid="domain-test-versions">
        <span>{t("domainTest.result.configVersion", {n: f.number(result.config_seq)})}</span>
        <span>{t("domainTest.result.catalogVersion", {n: f.number(result.catalog_version)})}</span>
      </p>

      {onCreateBypass || onReport ? (
        <div className="flex flex-wrap items-center gap-2">
          {onCreateBypass ? <PrimaryButton onPress={onCreateBypass}>{t("domainTest.result.createBypass")}</PrimaryButton> : null}
          {onReport ? (
            <Button variant="tertiary" onPress={onReport}>
              {t("domainTest.result.report")}
            </Button>
          ) : null}
        </div>
      ) : null}
    </Card>
  );
}

function Fact({label, children}: {label: string; children: ReactNode}) {
  return (
    <div className="contents">
      <dt className="text-muted">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </div>
  );
}

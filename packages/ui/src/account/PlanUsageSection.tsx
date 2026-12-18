"use client";

import {useAccountPlan, type PlanLimit} from "@ctrlz/api-client/hooks/plan.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";
import {useEffect, useRef} from "react";

import {SectionError} from "../feedback/SectionError.tsx";
import {LoadingBlock} from "../forms/LoadingBlock.tsx";
import {limitLevel, meterFraction} from "../data/limitMeter.ts";
import {AccountSection} from "./AccountSection.tsx";

// p7-admin-ops 7.4: "Plan and usage", a section of Account. The plan's name and description (the admin's words, so `dir="auto"`), then one row for each limit with a meter, "n of m",
// "set for your account" when the admin changed it for this account, a warning colour from 80 percent and "above your limit" when over, with the sentence that nothing was
// removed. `max_rules_per_request` has no count. For a per-parent limit the number is the largest parent, which `per` names. The anchor `#plan` is the target of the link a 422
// `exceeded` leaves behind. States: a skeleton, and the section error with Retry.

export function PlanUsageSection() {
  const t = useTranslations("account");
  const plan = useAccountPlan();
  const anchor = useRef<HTMLDivElement>(null);
  // The browser scrolls to `#plan` when the page is drawn, but this section exists only once the session has answered, so a link that opens Account
  // cold (the link of a 422 `exceeded`) would otherwise land at the top. Once, when the section appears with the fragment in the address.
  useEffect(() => {
    if (window.location.hash === "#plan") anchor.current?.scrollIntoView({block: "start"});
  }, []);
  return (
    <div id="plan" ref={anchor} className="scroll-mt-4">
      <AccountSection id="plan-usage" title={t("plan.title")} busy={plan.isPending}>
        {plan.isPending ? (
          <LoadingBlock rows={3} />
        ) : !plan.data ? (
          <SectionError error={plan.error} onRetry={() => void plan.refetch()} />
        ) : (
          <div className="bg-surface flex flex-col gap-4 rounded-(--radius-box) px-4 py-3 shadow-surface" data-testid="plan-usage">
            <div className="flex flex-col gap-0.5">
              <h3 className="text-foreground text-sm font-medium" data-testid="plan-name">
                <bdi dir="auto">{plan.data.plan.name}</bdi>
              </h3>
              {plan.data.plan.description ? (
                <p className="text-muted text-xs" data-testid="plan-description">
                  <bdi dir="auto">{plan.data.plan.description}</bdi>
                </p>
              ) : null}
            </div>
            <ul className="flex flex-col gap-4">
              {plan.data.limits.map((limit) => (
                <LimitRow key={limit.key} limit={limit} />
              ))}
            </ul>
            {plan.data.limits.some((l) => l.used !== undefined && l.used > l.limit) ? <p className="text-muted text-xs" data-testid="plan-over-note">{t("plan.overNote")}</p> : null}
          </div>
        )}
      </AccountSection>
    </div>
  );
}

function LimitRow({limit}: {limit: PlanLimit}) {
  const t = useTranslations("account");
  const format = useAppFormat();
  const level = limitLevel(limit.limit, limit.used);
  const name = t(`plan.limits.${limit.key}`);
  return (
    <li className="flex flex-col gap-1.5" data-testid={`plan-limit-${limit.key}`} data-level={level} data-custom={limit.custom}>
      <div className="flex flex-wrap items-baseline justify-between gap-x-4 gap-y-0.5 text-sm">
        <span className="font-medium">{name}</span>
        <span className="text-muted">
          {limit.used === undefined ? format.number(limit.limit) : t("plan.usedOf", {used: format.number(limit.used), limit: format.number(limit.limit)})}
        </span>
      </div>
      {limit.used !== undefined ? (
        <div role="meter" aria-label={name} aria-valuemin={0} aria-valuemax={limit.limit} aria-valuenow={Math.min(limit.used, limit.limit)} className="bg-default h-2 w-full overflow-hidden rounded-full">
          <div className={level === "over" ? "bg-danger h-full" : level === "warn" ? "bg-warning h-full" : "bg-accent h-full"} style={{width: `${Math.round(meterFraction(limit.limit, limit.used) * 100)}%`}} />
        </div>
      ) : null}
      <p className="text-muted flex flex-wrap gap-x-3 text-xs">
        {limit.custom ? <span data-testid={`plan-custom-${limit.key}`}>{t("plan.custom")}</span> : null}
        {limit.per ? <span>{t("plan.per", {name: limit.per})}</span> : null}
        {level === "warn" ? <span data-testid={`plan-warn-${limit.key}`}>{t("plan.warn")}</span> : null}
        {level === "over" ? <span className="text-(--danger-text)" data-testid={`plan-over-${limit.key}`}>{t("plan.over")}</span> : null}
      </p>
    </li>
  );
}

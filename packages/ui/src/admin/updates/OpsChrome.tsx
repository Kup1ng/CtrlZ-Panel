"use client";

import {useAckAlert, useAlerts} from "@ctrlz/api-client/admin/hooks/alerts.ts";
import {UPDATE_CLASSES, type UpdateClass} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link, usePathname} from "@ctrlz/i18n/navigation.ts";
import {Alert, buttonVariants, Button, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {keepFocus} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {ACME_ACCOUNT_CAS, acmeAccountWords, alertKey, alertsOfKinds, CERT_ALERT_KEYS} from "./opsParts.ts";

// p6-ops 10.2. The parts the pages of updates, bundles, trust and certificates have in common: the strip that moves between the three
// update pages, the banner of the open alerts of 6.6 (the words are ours, the API gives a kind and a key), and the skeleton of a list that
// is on its way. They are here so that the four states of a list read the same on every one of these pages (spec 8.7).

const TABS = [
  {id: "updates", href: "/updates"},
  {id: "bundles", href: "/updates/bundles"},
  {id: "trust", href: "/updates/trust"},
] as const;

/** Updates, Bundles and Trust are three pages of one section, so the sidebar has one entry and this strip moves between them. */
export function OpsNav() {
  const t = useTranslations("ops");
  const pathname = usePathname();
  // `/updates` is the section's first page and a prefix of the other two, so it is current only on its own address.
  const current = (href: string) => (href === "/updates" ? pathname === "/updates" : pathname === href || pathname.startsWith(`${href}/`));
  return (
    <nav aria-label={t("tabs.label")} className="mb-6 flex flex-wrap gap-2" data-testid="ops-nav">
      {TABS.map((tab) => {
        const active = current(tab.href);
        return (
          <Link key={tab.id} href={tab.href} aria-current={active ? "page" : undefined} className={buttonVariants({variant: active ? "secondary" : "ghost", size: "sm"})}>
            {t(`tabs.${tab.id}`)}
          </Link>
        );
      })}
    </nav>
  );
}

const STATUS = {critical: "danger", warning: "warning", info: "accent"} as const;
const TRUST_KEYS = ["root", "bundle", "policy", "catalog"] as const;

/**
 * The open alerts of the given kinds (6.6), `critical` first. A class or a certificate key in the alert's params is named in words; any other
 * key is left out, so a value the API sent is never printed as it came. Only `cert_row_refused` is closed by an admin's acknowledgement (6.6),
 * so it alone has the button.
 */
export function OpsAlerts({kinds, testId}: {kinds: readonly string[]; testId: string}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const alerts = useAlerts();
  const ack = useAckAlert();
  const {send} = useCheckedWrite();
  const rows = alertsOfKinds(alerts.data, kinds);
  if (rows.length === 0) return null;
  const nameOf = (key: string | null): string => {
    if (key && (UPDATE_CLASSES as readonly string[]).includes(key)) return t(`classes.${key as UpdateClass}.name`);
    if (key && (CERT_ALERT_KEYS as readonly string[]).includes(key)) return t(`certs.keys.${key as (typeof CERT_ALERT_KEYS)[number]}`);
    if (key && (TRUST_KEYS as readonly string[]).includes(key)) return t(`trust.roles.${key as (typeof TRUST_KEYS)[number]}`);
    if (key && (ACME_ACCOUNT_CAS as readonly string[]).includes(key)) return t(`acme.cas.${key as (typeof ACME_ACCOUNT_CAS)[number]}`);
    return t("alerts.noKey");
  };
  return (
    <section aria-label={t("alerts.region")} className="mb-6 flex flex-col gap-2" data-testid={testId}>
      {rows.map((alert) => {
        const words = acmeAccountWords(alert) ?? alert.kind;
        const known = t.has(`alerts.kinds.${words}.title` as never);
        const values = {name: nameOf(alertKey(alert))};
        return (
          <Alert key={alert.id} status={STATUS[alert.severity]} data-alert-kind={alert.kind}>
            <Alert.Indicator />
            <Alert.Content className="min-w-0">
              <Alert.Title>{known ? t(`alerts.kinds.${words}.title` as never, values as never) : t("alerts.unknownTitle")}</Alert.Title>
              {known ? <Alert.Description className="[overflow-wrap:anywhere]">{t(`alerts.kinds.${words}.text` as never, values as never)}</Alert.Description> : null}
              <p className="text-muted mt-1 text-xs">
                <Tech>{alert.kind}</Tech> · {format.dateTime(alert.created_at)}
              </p>
            </Alert.Content>
            {alert.kind === "cert_row_refused" ? (
              <Button size="sm" variant="tertiary" isPending={ack.isPending && ack.variables === alert.id} onPress={() => keepFocus(() => send(() => ack.mutateAsync(alert.id)).catch(() => undefined))}>
                {t("alerts.ack")}
              </Button>
            ) : null}
          </Alert>
        );
      })}
    </section>
  );
}

/** A list on its way: busy, named, and the size of what will come, so the page does not jump when it arrives. */
export function ListSkeleton({label, rows = 3, className}: {label: string; rows?: number; className?: string}): ReactNode {
  return (
    <div role="status" aria-busy="true" aria-label={label} className={["flex flex-col gap-3", className ?? ""].join(" ").trim()}>
      {Array.from({length: rows}, (_, i) => (
        <Skeleton key={i} className="h-24 w-full rounded-(--radius-box)" />
      ))}
    </div>
  );
}

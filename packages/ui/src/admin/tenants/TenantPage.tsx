"use client";

import {useTenant} from "@ctrlz/api-client/admin/hooks/tenants.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, buttonVariants, Skeleton, Tabs} from "@heroui/react";
import {useSearchParams} from "next/navigation";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {urlWith} from "../../dialog/useUrlDialog.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {Tech} from "../../data/Tech.tsx";
import {PageHeader, type HeaderAction} from "../../shell/PageHeader.tsx";
import {OneTimeResult} from "../shared/OneTimeResult.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {PlanTab} from "./PlanTab.tsx";
import {tenantActions} from "./tenantParts.ts";
import {TenantDialogs, type Ask, type Secret} from "./TenantDialogs.tsx";
import {EndpointsTab, HistoryTab, OverviewTab, SecurityTab, StatusChip} from "./TenantTabs.tsx";

// p7-admin-ops 5.1: one user, for the support desk. Facts and counts and a few acts, never a log row or the content of a profile (D19). The tabs are the address
// (`?tab=`, replaced and not pushed), as on a node. The page holds ONE `Ask`: the dialog of the act the admin chose, mounted only while it is open. A one-time
// password that a reset or a re-issue answers is held here in state, in `OneTimeResult`, and goes when that closes; it is in no address and no cache.

const TABS = ["overview", "security", "plan", "endpoints", "history"] as const;
type Tab = (typeof TABS)[number];
const tabOf = (value: string | null): Tab => ((TABS as readonly string[]).includes(value ?? "") ? (value as Tab) : "overview");

export function BackToUsers() {
  const t = useTranslations("p7");
  return (
    <Link href="/users" className={buttonVariants({variant: "ghost", size: "sm", className: "mb-2 self-start"})} data-testid="back-to-users">
      <Icon name="chevron" className="size-4 ltr:rotate-180" />
      {t("tenant.back")}
    </Link>
  );
}

export function TenantPage({id}: {id: string}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const tab = tabOf(useSearchParams().get("tab"));
  const selectTab = (next: Tab) => window.history.replaceState(null, "", urlWith(window.location.href, "tab", next === "overview" ? null : next));
  const tenant = useTenant(id);
  const [ask, setAsk] = useState<Ask | null>(null);
  const [secret, setSecret] = useState<Secret | null>(null);

  if (tenant.isPending) {
    return (
      <>
        <BackToUsers />
        <PageHeader icon="users" title={t("tenant.title")} />
        <div role="status" aria-busy="true" aria-label={t("tenant.loading")} className="flex flex-col gap-4">
          <Skeleton className="h-16 w-full rounded-(--radius-box)" />
          <Skeleton className="h-64 w-full rounded-(--radius-box)" />
        </div>
      </>
    );
  }

  if (!tenant.data) {
    return (
      <>
        <BackToUsers />
        {/* A page has one h1 in every state, so the title of the page stands here while there is no phone number to name it. */}
        <PageHeader icon="users" title={t("tenant.title")} />
        {hasCode(tenant.error, "not_found") ? (
          <SectionEmpty icon="users" title={t("tenant.notFound.title")} description={t("tenant.notFound.text")} size="md" />
        ) : (
          <SectionError error={tenant.error} onRetry={keepRetry(() => tenant.refetch())} />
        )}
      </>
    );
  }

  const view = tenant.data;
  const can = tenantActions(view);
  const actions: HeaderAction[] = [
    ...(can.suspend ? [{id: "suspend", label: t("tenant.actions.suspend"), icon: "lock" as const, onAction: () => setAsk({kind: "suspend"})}] : []),
    ...(can.activate ? [{id: "activate", label: t("tenant.actions.activate"), icon: "unlock" as const, onAction: () => setAsk({kind: "activate"})}] : []),
    ...(can.undelete ? [{id: "undelete", label: t("tenant.actions.undelete"), icon: "check" as const, onAction: () => setAsk({kind: "undelete"})}] : []),
    ...(can.delete ? [{id: "delete", label: t("tenant.actions.delete"), icon: "trash" as const, variant: "danger" as const, onAction: () => setAsk({kind: "delete"})}] : []),
  ];

  return (
    <>
      <BackToUsers />
      <PageHeader icon="users" title={view.phone_e164} subtitle={t("tenant.subtitle")} actions={actions} />
      <div className="flex flex-wrap items-center gap-2" data-testid="tenant-header-status">
        <StatusChip status={view.status} testId="tenant-header-chip" />
      </div>
      {view.status === "suspended" ? (
        <Alert status="warning" className="mt-3" data-testid="tenant-suspended-banner" data-held={view.admin_hold}>
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>{t(view.admin_hold ? "tenant.banner.held" : "tenant.banner.suspended")}</Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {view.phone_change ? (
        <Alert status="warning" className="mt-3" data-testid="tenant-phone-change">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Description>
              {t.rich("tenant.banner.phoneChange", {
                phone: view.phone_change.new_phone_masked,
                date: format.dateTime(view.phone_change.apply_after),
                tech: (chunks) => <Tech>{chunks}</Tech>,
              })}
            </Alert.Description>
          </Alert.Content>
          {can.cancelPhone ? (
            <Button size="sm" variant="secondary" onPress={() => setAsk({kind: "cancelPhone"})} data-testid="tenant-cancel-phone-change">
              {t("tenant.actions.cancelPhoneChange")}
            </Button>
          ) : null}
        </Alert>
      ) : null}
      <RefreshFailed error={tenant.error} onRetry={() => tenant.refetch()} />
      <div data-testid="tenant-page" data-tenant={view.tenant_id} data-status={view.status}>
        <Tabs selectedKey={tab} onSelectionChange={(key) => selectTab(key as Tab)} className="w-full">
          <Tabs.ListContainer className="overflow-x-auto">
            <Tabs.List aria-label={t("tenant.tabs.label")}>
              {TABS.map((tabId) => (
                <Tabs.Tab key={tabId} id={tabId}>
                  {t(`tenant.tabs.${tabId}`)}
                  <Tabs.Indicator />
                </Tabs.Tab>
              ))}
            </Tabs.List>
          </Tabs.ListContainer>
          <Tabs.Panel id="overview" className="pt-6">
            <OverviewTab view={view} />
          </Tabs.Panel>
          <Tabs.Panel id="security" className="pt-6">
            <SecurityTab view={view} onAsk={setAsk} />
          </Tabs.Panel>
          <Tabs.Panel id="plan" className="pt-6">
            <PlanTab view={view} />
          </Tabs.Panel>
          <Tabs.Panel id="endpoints" className="pt-6">
            <EndpointsTab view={view} onAsk={setAsk} />
          </Tabs.Panel>
          <Tabs.Panel id="history" className="pt-6">
            <HistoryTab view={view} />
          </Tabs.Panel>
        </Tabs>
      </div>
      <TenantDialogs view={view} ask={ask} onClose={() => setAsk(null)} onSecret={setSecret} />
      {secret ? (
        <OneTimeResult
          title={t(`tenant.secret.${secret.title}.title`)}
          intro={t("tenant.secret.intro", {phone: view.phone_e164})}
          values={[{id: "password", label: t("tenant.secret.label"), value: secret.password, copyLabel: t("tenant.secret.copy")}]}
          onClose={() => setSecret(null)}
          returnFocus={() => document.querySelector<HTMLElement>('[data-testid="tenant-reset"]')}
        />
      ) : null}
    </>
  );
}

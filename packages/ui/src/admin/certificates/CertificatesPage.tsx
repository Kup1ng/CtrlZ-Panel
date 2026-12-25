"use client";

import {useDomainWatched} from "@ctrlz/api-client/admin/hooks/domain.ts";
import {opsKeys, useAcmeOrders, useAcmeSettings, useOpsCertificates, type AcmeOrderRow, type CertificateRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, buttonVariants, Chip} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {Fragment, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {TechDocLink} from "../shared/TechDocLink.tsx";
import {CertUploadDialog} from "../domain/CertUploadDialog.tsx";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry, restoreFocusLater} from "../shared/restoreFocus.ts";
import {ListSkeleton, OpsAlerts} from "../updates/OpsChrome.tsx";
import {CERT_ALERT_KINDS, errorKey} from "../updates/opsParts.ts";
import {useNow} from "../updates/useNow.ts";
import {ACME_DIALOG, AcmeSettingsDialog} from "./AcmeSettingsDialog.tsx";
import {CertCard} from "./CertCard.tsx";
import {RetireDialog, RevokeDialog} from "./CertDialogs.tsx";
import {ackCounts, cardTargets, orderIsOpen, type CardTarget} from "./certParts.ts";
import {setupDone, type WebKind} from "./webParts.ts";

// p6-ops 10.2, "Certificates" (`/certificates`). A card for the wildcard of each live zone, for the panel host and for the admin host: where the
// certificate comes from, which CA, the names, valid until, when it is renewed and its state, with Issue, Test (staging), Upload, Revoke and Retire;
// below, the last orders with what each node acked and what the hub saw. The Domain page (P4) keeps the zone and the hosts and links here.
// The cards of the panel and admin hosts also hold the steps of the automatic certificate (5.11 item 10).
// The page reads the domain settings for the cards, the certificates with their CA and renewal time, the ACME settings (which decide whether Issue
// is open and say why not) and the orders, and asks again every 15 s while a person is at it. No screen here shows a key or a token.

export function CertificatesPage() {
  const t = useTranslations("ops");
  const now = useNow();
  const queryClient = useQueryClient();
  const domain = useDomainWatched();
  const certs = useOpsCertificates();
  const orders = useAcmeOrders();
  const settings = useAcmeSettings();
  const acme = useUrlDialog("dialog");
  const [uploading, setUploading] = useState<CardTarget | null>(null);
  const [revoking, setRevoking] = useState<CertificateRow | null>(null);
  const [retiring, setRetiring] = useState<CertificateRow | null>(null);

  const rows = certs.data?.pages.flatMap((p) => p.items) ?? [];
  const orderRows = orders.data?.pages.flatMap((p) => p.items) ?? [];
  const targets = domain.data ? cardTargets(domain.data, now) : [];
  const ready = !!domain.data && !!certs.data;
  // The order of the whole setup is said once, before the first card of a host, while one of them is not done (p6-ops 5.11 item 7).
  const webKinds = targets.flatMap((target): WebKind[] => (target.kind === "panel" || target.kind === "admin" ? [target.kind] : []));
  const introBefore = settings.data && webKinds.some((kind) => !setupDone(kind, settings.data!, now)) ? webKinds[0] : undefined;

  return (
    <>
      <PageHeader
        icon="shield"
        title={t("pages.certificates.title")}
        subtitle={t("pages.certificates.subtitle")}
        actions={[{id: "acme", label: t("acme.open"), icon: "settings", direct: true, onAction: () => acme.open(ACME_DIALOG)}]}
      />
      <TechDocLink id="certificates" />
      <OpsAlerts kinds={CERT_ALERT_KINDS} testId="cert-alerts" />
      {domain.isPending || certs.isPending ? <ListSkeleton label={t("certs.loading")} rows={3} /> : null}
      {!ready && !domain.isPending && !certs.isPending ? <SectionError error={domain.error ?? certs.error} onRetry={keepRetry(() => Promise.all([domain.refetch(), certs.refetch()]))} /> : null}
      {ready && (domain.error || certs.error) ? <RefreshFailed error={domain.error ?? certs.error} onRetry={() => Promise.all([domain.refetch(), certs.refetch()])} /> : null}
      {ready && !settings.data && settings.error ? <SectionError error={settings.error} onRetry={keepRetry(() => settings.refetch())} /> : null}
      {ready && targets.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="certs-no-domain">
          <SectionEmpty
            icon="domain"
            title={t("certs.noDomain.title")}
            description={t("certs.noDomain.text")}
            size="md"
            className="py-10"
            action={
              <Link href="/domain" className={buttonVariants({variant: "secondary", size: "sm"})}>
                {t("certs.noDomain.action")}
              </Link>
            }
          />
        </div>
      ) : null}
      {ready && targets.length > 0 ? (
        <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="cert-cards">
          {targets.map((target) => (
            <Fragment key={target.id}>
              {target.kind === introBefore ? <WebOrder /> : null}
              <CertCard
                target={target}
                rows={rows}
                orders={orderRows}
                settings={settings.data}
                web={domain.data?.web_hosts}
                now={now}
                onUpload={setUploading}
                onRevoke={setRevoking}
                onRetire={setRetiring}
                onSettings={() => acme.open(ACME_DIALOG)}
              />
            </Fragment>
          ))}
        </div>
      ) : null}

      <OrdersSection orders={orderRows} pending={orders.isPending} error={orders.error} hasData={!!orders.data} onRetry={() => orders.refetch()} hasMore={!!orders.hasNextPage} fetching={orders.isFetchingNextPage} onMore={() => void orders.fetchNextPage()} />

      <CertUploadDialog
        open={uploading !== null}
        initialKind={uploading?.kind}
        onClose={() => {
          setUploading(null);
          // The upload dialog refreshes the Domain page's list; this page's own list (with the CA and the renewal time) is asked again as well.
          void queryClient.invalidateQueries({queryKey: opsKeys.certificates});
          restoreFocusLater(() => document.querySelector<HTMLElement>('[data-testid^="cert-upload-"]'));
        }}
      />
      <RevokeDialog row={revoking} rows={rows} onClose={() => setRevoking(null)} />
      <RetireDialog row={retiring} rows={rows} now={now} web={domain.data?.web_hosts} onClose={() => setRetiring(null)} />
      <AcmeSettingsDialog />
    </>
  );
}

/** The order of the whole setup of the web hosts, across both cards (p6-ops 5.11 item 7). */
function WebOrder() {
  const t = useTranslations("ops");
  return (
    <section className="bg-surface shadow-surface flex flex-col gap-2 rounded-(--radius-box) p-6 lg:col-span-2" aria-labelledby="web-order-title" data-testid="web-order">
      <h2 id="web-order-title" className="text-base font-medium">
        {t("certs.web.order.title")}
      </h2>
      <ol className="flex list-decimal flex-col gap-1 ps-5 text-sm">
        {(["release", "zone", "caa", "cname", "switches"] as const).map((step) => (
          <li key={step}>{t(`certs.web.order.${step}`)}</li>
        ))}
      </ol>
      <p className="text-muted text-sm">{t("certs.web.order.note")}</p>
    </section>
  );
}

const ORDER_COLOR = {queued: "default", presenting: "accent", validating: "accent", waiting_node: "warning", done: "success", failed: "danger"} as const;

function OrdersSection({
  orders,
  pending,
  error,
  hasData,
  onRetry,
  hasMore,
  fetching,
  onMore,
}: {
  orders: readonly AcmeOrderRow[];
  pending: boolean;
  error: unknown;
  hasData: boolean;
  onRetry: () => unknown;
  hasMore: boolean;
  fetching: boolean;
  onMore: () => void;
}) {
  const t = useTranslations("ops");
  return (
    <section aria-labelledby="orders-title" className="mt-10 flex flex-col gap-3" data-testid="acme-orders">
      <div className="flex flex-col gap-1">
        <h2 id="orders-title" className="text-base font-medium">
          {t("orders.title")}
        </h2>
        <p className="text-muted max-w-2xl text-sm">{t("orders.text")}</p>
      </div>
      {pending ? <ListSkeleton label={t("orders.loading")} rows={2} /> : null}
      {!hasData && !pending ? <SectionError error={error} onRetry={keepRetry(onRetry)} /> : null}
      {hasData && error ? <RefreshFailed error={error} onRetry={onRetry} /> : null}
      {hasData && orders.length === 0 ? (
        <div className="bg-surface rounded-(--radius-box) shadow-surface" data-testid="orders-empty">
          <SectionEmpty icon="shield" title={t("orders.empty.title")} description={t("orders.empty.text")} size="md" className="py-8" />
        </div>
      ) : null}
      {orders.length > 0 ? (
        <ul className="bg-surface shadow-surface divide-separator flex flex-col divide-y rounded-(--radius-box)">
          {orders.map((o) => (
            <li key={o.id}>
              <Order order={o} />
            </li>
          ))}
        </ul>
      ) : null}
      {hasMore ? (
        <Button variant="secondary" className="self-center" isPending={fetching} onPress={onMore}>
          {t("orders.more")}
        </Button>
      ) : null}
    </section>
  );
}

function Order({order}: {order: AcmeOrderRow}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const counts = ackCounts(order);
  const err = errorKey(order.error_code);
  return (
    <article className="flex flex-col gap-2 p-4" data-testid={`order-${order.id}`} data-state={order.state} aria-label={t("orders.rowLabel", {kind: t(`certs.cards.${order.kind}.title`), when: format.dateTime(order.created_at)})}>
      <div className="flex flex-wrap items-center gap-2">
        <Chip size="sm" variant="soft" color={ORDER_COLOR[order.state]}>
          <Icon name={order.state === "done" ? "check" : order.state === "failed" ? "error" : "info"} className="size-3.5" />
          <Chip.Label>{t(`orders.state.${order.state}`)}</Chip.Label>
        </Chip>
        <span className="text-sm font-medium">{t(`certs.cards.${order.kind}.title`)}</span>
        <span className="text-muted text-xs">{t(`orders.purpose.${order.purpose}`)}</span>
        {order.ca ? <Tech className="text-muted text-xs">{order.ca}</Tech> : null}
        <span className="text-muted ms-auto text-xs">{format.relative(order.created_at)}</span>
      </div>
      <p className="text-xs">
        <Tech className="[overflow-wrap:anywhere]">{order.names.join(", ")}</Tech>
      </p>
      {err ? (
        <p className="text-sm text-(--danger-text)" data-testid={`order-error-${order.id}`}>
          {t(err as never)}
          {order.error_detail ? (
            <>
              {" "}
              <Tech className="text-xs [overflow-wrap:anywhere]">{order.error_detail}</Tech>
            </>
          ) : null}
        </p>
      ) : null}
      {order.state === "waiting_node" && order.next_try_at ? <p className="text-muted text-xs">{t("orders.nextTry", {when: format.relative(order.next_try_at)})}</p> : null}
      {order.nodes.length > 0 ? (
        <div className="flex flex-col gap-1">
          <p className="text-muted text-xs" data-testid={`order-counts-${order.id}`}>
            {t("orders.counts", {acked: counts.acked, seen: counts.seen, total: counts.total})}
          </p>
          <ul className="flex flex-col gap-0.5 text-xs">
            {order.nodes.map((n) => (
              <li key={n.node_id} className="flex flex-wrap gap-x-3" data-testid={`order-node-${order.id}-${n.name}`}>
                <span className="font-medium">{n.name}</span>
                <span>{n.acked_at ? t("orders.acked", {when: format.time(n.acked_at)}) : <span className="text-muted">{t("orders.notAcked")}</span>}</span>
                <span>{n.seen_at ? t("orders.seen", {when: format.time(n.seen_at)}) : <span className="text-muted">{t("orders.notSeen")}</span>}</span>
              </li>
            ))}
          </ul>
        </div>
      ) : null}
      {orderIsOpen(order) && order.nodes.length === 0 ? <p className="text-muted text-xs">{t("orders.noNodesYet")}</p> : null}
    </article>
  );
}

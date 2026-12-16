"use client";

import {useClaimLink, useIpClaims, useReleaseIpClaim, useSetIpClaimAutoDelete, type IPClaim} from "@ctrlz/api-client/hooks/clients.ts";
import type {Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Chip, Label, Switch, Tooltip, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useId, useRef, useState} from "react";

import {DbipCredit} from "../../data/DbipCredit.tsx";
import {ListRow, ListRowSkeleton, RowList} from "../../data/ListRow.tsx";
import {Tech} from "../../data/Tech.tsx";
import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {useDeviceDialog} from "../../dialog/useDeviceDialog.ts";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError} from "../../forms/FormError.tsx";
import {useApiForm} from "../../forms/useApiForm.ts";
import {FreeDnsLegacyOff} from "../../freeDns/FreeDnsNotices.tsx";
import {Cancelled, useGuardedWrite} from "../useGuardedWrite.tsx";
import {ClaimLinkCard, copyClaimLink, useMakeLink} from "./ClaimLinkCard.tsx";
import {hasActiveClaim, hasAutoDelete, releaseEmptiesStack, setBySupport} from "./ipModel.ts";

// The Plain DNS addresses of an Endpoint (spec p3 4.6 Screens, 10; D82, owner answers 66 and 73). An address gets here only by a press of the Endpoint's
// link from its network, so the section is the link (ClaimLinkCard) and the list of what the link has made: each address with when it was
// registered and last used, an auto-delete toggle, and a Delete button. There is no way to add an address by hand; a range is support's.

export function ClaimsSection({endpoint}: {endpoint: Endpoint}) {
  const t = useTranslations("endpoints");
  const claims = useIpClaims(endpoint.id);
  const devices = useDeviceDialog();
  const [releasing, setReleasing] = useState<IPClaim | null>(null);
  const rows = claims.data ?? [];

  let body;
  if (claims.isError && !claims.data) body = <SectionError error={claims.error} onRetry={() => void claims.refetch()} />;
  else if (!claims.data)
    body = (
      <div role="status" aria-label={t("ips.claims.loading")}>
        <ListRowSkeleton />
      </div>
    );
  else if (rows.length === 0) body = <SectionEmpty icon="globe" title={t("ips.claims.empty")} description={t("ips.claims.emptyText")} />;
  else
    body = (
      <RowList aria-label={t("ips.claims.listLabel")}>
        {rows.map((claim) => (
          <ClaimRow key={claim.id} endpoint={endpoint} claim={claim} onDelete={() => setReleasing(claim)} />
        ))}
      </RowList>
    );

  return (
    <section aria-labelledby="claims-title" className="flex flex-col gap-3" data-testid="claims-section">
      <div className="min-w-0">
        <h2 id="claims-title" className="text-base font-medium">
          {t("ips.claims.title")}
        </h2>
        <p className="text-muted text-sm">{t("ips.claims.text")}</p>
      </div>
      {!endpoint.legacy_dns ? (
        <Alert status="warning" role="status">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Title>{t("ips.claims.legacyOffTitle")}</Alert.Title>
            <Alert.Description>{t("ips.claims.legacyOff")}</Alert.Description>
            <FreeDnsLegacyOff className="text-sm" />
            <Button size="sm" variant="outline" className="mt-2" onPress={() => devices.open("edit", endpoint.id)}>
              {t("ips.claims.legacyOffLink")}
            </Button>
          </Alert.Content>
        </Alert>
      ) : claims.data && !hasActiveClaim(claims.data) ? (
        <NoLinkedBanner endpoint={endpoint} />
      ) : null}
      <ClaimLinkCard endpoint={endpoint} />
      {body}
      {rows.length > 0 ? <p className="text-muted text-sm">{t("ips.claims.unknown")}</p> : null}
      {rows.some((r) => r.city || r.isp) ? <DbipCredit /> : null}
      {releasing ? <ReleaseDialog endpoint={endpoint} claim={releasing} onClose={() => setReleasing(null)} /> : null}
    </section>
  );
}

// "Plain DNS on this Endpoint answers only linked networks": shown from the data, for an Endpoint with Plain DNS on and no active address,
// with Make link when it has no link and Copy when it has one (spec p3 4.6 Migration, last paragraph).
function NoLinkedBanner({endpoint}: {endpoint: Endpoint}) {
  const t = useTranslations("endpoints");
  const c = useTranslations("common");
  const link = useClaimLink(endpoint.id);
  const {make, rotate} = useMakeLink(endpoint.id);
  const url = link.data?.url ?? null;
  return (
    <Alert status="accent" role="status" data-testid="claims-no-linked">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{t("ips.claims.noLinkedTitle")}</Alert.Title>
        <Alert.Description>{t("ips.claims.noLinkedText")}</Alert.Description>
        {link.data ? (
          url ? (
            <Button size="sm" variant="outline" className="mt-2" onPress={() => void copyClaimLink(url, c("copied"), c("copyFailed"))}>
              <Icon name="copy" className="size-4" />
              {t("ips.claims.noLinkedCopy")}
            </Button>
          ) : (
            <Button size="sm" variant="outline" className="mt-2" isPending={rotate.isPending} onPress={() => void make(t("ips.link.made"))}>
              <Icon name="link" className="size-4" />
              {t("ips.link.make")}
            </Button>
          )
        ) : null}
      </Alert.Content>
    </Alert>
  );
}

function ClaimRow({endpoint, claim, onDelete}: {endpoint: Endpoint; claim: IPClaim; onDelete: () => void}) {
  const t = useTranslations("endpoints");
  const format = useAppFormat();
  const patch = useSetIpClaimAutoDelete();
  const hintId = useId();
  const [hintOpen, setHintOpen] = useState(false);
  const place = [claim.city, claim.isp].filter(Boolean).join(" · ");
  const hint = t("ips.claims.autoDeleteHint");

  function toggle(on: boolean) {
    patch.mutate(
      {endpointId: endpoint.id, claimId: claim.id, autoDelete: on},
      {onError: () => toast.danger(t("ips.claims.autoDeleteFailed"))},
    );
  }

  return (
    <ListRow
      roomy
      stacked
      icon={<Icon name="globe" className="size-5" />}
      title={
        <span className="flex min-w-0 flex-wrap items-center gap-2">
          <Tech className="truncate text-sm">{claim.cidr}</Tech>
          {setBySupport(claim) ? (
            <Chip size="sm" variant="soft">
              <Chip.Label>{t("ips.claims.bySupport")}</Chip.Label>
            </Chip>
          ) : null}
          {claim.state === "suspended" ? (
            <Chip size="sm" variant="soft" color="danger">
              <Chip.Label>{t("ips.claims.suspended")}</Chip.Label>
            </Chip>
          ) : null}
        </span>
      }
      subtitle={place ? <bdi>{place}</bdi> : t(`ips.claims.source.${claim.source}`)}
      counters={
        <div className="flex flex-col gap-1">
          <div className="text-muted flex flex-wrap gap-x-3 gap-y-0.5 text-xs">
            <span>{t("ips.claims.registered", {when: format.dateTime(claim.created_at)})}</span>
            <span>{claim.last_seen_at ? t("ips.claims.lastActivity", {when: format.relative(claim.last_seen_at)}) : t("ips.claims.noActivity")}</span>
          </div>
          {hasAutoDelete(claim) ? (
            <div className="flex items-center gap-1">
              <Switch size="sm" isSelected={claim.auto_delete} isDisabled={patch.isPending} onChange={toggle} aria-label={t("ips.claims.autoDeleteAria", {cidr: claim.cidr})} aria-describedby={hintId}>
                <Switch.Content>
                  <Switch.Control>
                    <Switch.Thumb />
                  </Switch.Control>
                  <Label className="text-xs">{t("ips.claims.autoDelete")}</Label>
                </Switch.Content>
              </Switch>
              <Tooltip delay={300}>
                <Button isIconOnly size="sm" variant="ghost" aria-label={t("ips.claims.autoDeleteInfoAria", {cidr: claim.cidr})} aria-expanded={hintOpen} onPress={() => setHintOpen((open) => !open)}>
                  <Icon name="info" className="size-4" />
                </Button>
                <Tooltip.Content>
                  <p className="max-w-64 text-xs">{hint}</p>
                </Tooltip.Content>
              </Tooltip>
              {/* The tooltip needs a pointer or a keyboard; the same sentence is read by a screen reader here and shown below on a tap. */}
              <span id={hintId} className="sr-only">
                {hint}
              </span>
            </div>
          ) : null}
          {hintOpen ? <p className="text-muted text-xs">{hint}</p> : null}
        </div>
      }
      trailing={
        <Button isIconOnly size="sm" variant="ghost" isDisabled={claim.state === "suspended"} aria-label={t("ips.claims.deleteAria", {cidr: claim.cidr})} onPress={onDelete}>
          <Icon name="trash" className="size-4" />
        </Button>
      }
    />
  );
}

function ReleaseDialog({endpoint, claim, onClose}: {endpoint: Endpoint; claim: IPClaim; onClose: () => void}) {
  const t = useTranslations("endpoints");
  const c = useTranslations("common");
  const release = useReleaseIpClaim();
  const guarded = useGuardedWrite();
  const form = useApiForm({fieldNamespace: "profiles"});
  const busy = useRef(false);
  const [pending, setPending] = useState(false);

  async function submit() {
    if (busy.current || form.blocked) return;
    busy.current = true;
    setPending(true);
    form.clear();
    try {
      await guarded.run((extra) => release.mutateAsync({endpointId: endpoint.id, claimId: claim.id, ...(extra.lock_passwords ? {lockPasswords: extra.lock_passwords} : {})}), [endpoint], {takesAll: releaseEmptiesStack(endpoint.legacy_dns, claim), reset: release.reset});
      toast.success(t("ips.claims.deleted"));
      onClose();
    } catch (error) {
      if (!(error instanceof Cancelled)) form.fail(error);
    } finally {
      busy.current = false;
      setPending(false);
    }
  }

  return (
    <>
      <DialogFrame
        isOpen
        onClose={onClose}
        isLocked={pending}
        title={t("ips.claims.deleteTitle", {cidr: claim.cidr})}
        footer={
          <>
            <Button variant="tertiary" isDisabled={pending} onPress={onClose}>
              {c("cancel")}
            </Button>
            <Button variant="danger" isPending={pending} isDisabled={form.retryIn > 0} onPress={() => void submit()}>
              {t("ips.claims.deleteSubmit")}
            </Button>
          </>
        }
      >
        <AuthForm form={form} onSubmit={() => void submit()}>
          <p className="text-sm">{t("ips.claims.deleteText")}</p>
          <FormError error={form.formError} form={form} onRetry={() => void submit()} />
        </AuthForm>
      </DialogFrame>
      {guarded.dialogs}
    </>
  );
}

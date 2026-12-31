"use client";

import {nodeQueryOptions, useAddressesGivenUp, type NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {usePutNodeBindAddresses} from "@ctrlz/api-client/admin/hooks/resolver.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {SectionError} from "../../feedback/SectionError.tsx";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {keepFocus, keepRetry} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {IpField} from "./IpField.tsx";
import {Facts, NodeCard} from "./NodeCard.tsx";
import {looksLikeIp} from "./nodeParts.ts";

// p4b-proxy 9.1 and 14.1, `?tab=addresses`: the addresses the clients are given (edited on the overview, with the pair's warnings), the bind
// addresses the node listens on (edited here), what the node said when it could not use one, and the old advertised addresses with the day
// they are safe to give to anyone else.

type Draft = {dns_bind_ip: string; proxy_bind_ip: string};
const draftOf = (n: Pick<NodeView, "dns_bind_ip" | "proxy_bind_ip">): Draft => ({dns_bind_ip: n.dns_bind_ip ?? "", proxy_bind_ip: n.proxy_bind_ip ?? ""});
const same = (a: Draft, b: Draft) => a.dns_bind_ip.trim() === b.dns_bind_ip.trim() && a.proxy_bind_ip.trim() === b.proxy_bind_ip.trim();

export function NodeAddressesTab({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  return (
    <div className="grid items-start gap-6 lg:grid-cols-2" data-testid="node-addresses-tab">
      <AdvertisedCard node={node} />
      <BindCard key={`bind-${node.id}`} node={node} />
      <OldAddresses node={node} />
      <p className="text-muted lg:col-span-2 text-xs">{t("node.addressesTab.change")}</p>
    </div>
  );
}

function AdvertisedCard({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  const row = (id: string, label: string, value: string | undefined) => ({id, label, value: value ? <Tech>{value}</Tech> : t("nodes.noAddress")});
  return (
    <NodeCard title={t("node.addressesTab.advertised.title")} description={t("node.addressesTab.advertised.text")} testId="addresses-advertised">
      <Facts
        rows={[
          row("adv-dns", t("node.addresses.dns"), node.dns_advertised_ip),
          row("adv-proxy", t("node.addresses.proxy"), node.proxy_advertised_ip),
          ...(node.free_advertised_ip ? [row("adv-free", t("node.addresses.freeAdvertised"), node.free_advertised_ip)] : []),
        ]}
      />
      <p className="text-muted flex items-start gap-2 text-sm">
        <Icon name="info" className="mt-0.5 size-4 shrink-0" />
        <span>{node.pair_peer_id ? t("node.addresses.pairedNote") : t("node.addresses.freeNote")}</span>
      </p>
    </NodeCard>
  );
}

function BindCard({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  const a = useTranslations("admin");
  const save = usePutNodeBindAddresses();
  const {write, pending} = useCheckedWrite();
  const form = useAdminForm();
  const busy = useRef(false);
  const server = draftOf(node);
  // The draft is two strings, each its own state, and `base` is what the server held when they were last taken from it. A server value
  // that moved while nothing was typed is followed; one that moved under an edit stops the save (the note below), and the write reads the node
  // again before it sends, also after the fresh-code dialog (useCheckedWrite), so another admin's address is never overwritten unseen.
  const [base, setBase] = useState<Draft>(server);
  const [dns, setDns] = useState(server.dns_bind_ip);
  const [proxy, setProxy] = useState(server.proxy_bind_ip);
  const draft: Draft = {dns_bind_ip: dns, proxy_bind_ip: proxy};
  const take = (next: Draft) => {
    setBase(next);
    setDns(next.dns_bind_ip);
    setProxy(next.proxy_bind_ip);
  };
  const dirty = !same(draft, base);
  const moved = !same(server, base);
  if (moved && !dirty) take(server);
  const conflict = moved && dirty;
  const revoked = node.status === "revoked";
  const error = node.bind_error;

  async function submit() {
    if (busy.current || form.blocked || !dirty || conflict || revoked) return;
    const next: Draft = {dns_bind_ip: dns.trim(), proxy_bind_ip: proxy.trim()};
    const bad = (["dns_bind_ip", "proxy_bind_ip"] as const).find((f) => !looksLikeIp(next[f]));
    if (bad) return form.setFieldError(bad, t("node.addresses.invalid"));
    busy.current = true;
    form.clear();
    let saved: NodeView | undefined;
    try {
      const written = await write({options: nodeQueryOptions(node.id), pick: draftOf, seen: base, same}, async () => {
        saved = await save.mutateAsync({id: node.id, ...next});
      });
      if (!written || !saved) return;
      // The node as the hub answered it is the new base, the same document the query now holds (the hook puts it there), so the draft is
      // never compared with the addresses from before the save.
      take(draftOf(saved));
      toast.success(t("node.bind.saved"));
    } catch (e) {
      if (!isHandledError(e)) form.fail(e);
    } finally {
      busy.current = false;
    }
  }

  return (
    <NodeCard title={t("node.bind.title")} description={t("node.bind.text")} testId="node-bind">
      {error ? (
        <div className="border-warning flex items-start gap-2 rounded-(--radius-box) border p-3 text-sm" role="status" data-testid="bind-error" data-bind-error={error}>
          <Icon name="warning" className="mt-0.5 size-4 shrink-0" />
          <span>{t(`node.bind.errors.${error}`)}</span>
        </div>
      ) : null}
      {revoked ? (
        <p className="text-muted text-sm">{t("node.addresses.revoked")}</p>
      ) : (
        <AuthForm form={form} onSubmit={() => void submit()}>
          <IpField
            name="dns_bind_ip"
            label={t("node.addresses.bindDns")}
            value={dns}
            isDisabled={pending}
            error={form.fieldMessage("dns_bind_ip")}
            onChange={(value) => {
              setDns(value);
              form.clearField("dns_bind_ip");
            }}
          />
          <IpField
            name="proxy_bind_ip"
            label={t("node.addresses.bindProxy")}
            value={proxy}
            isDisabled={pending}
            error={form.fieldMessage("proxy_bind_ip")}
            onChange={(value) => {
              setProxy(value);
              form.clearField("proxy_bind_ip");
            }}
          />
          <p className="text-muted flex items-start gap-2 text-sm" data-testid="bind-note">
            <Icon name="info" className="mt-0.5 size-4 shrink-0" />
            <span>{t("node.bind.note")}</span>
          </p>
          {conflict ? (
            <div className="border-warning flex flex-wrap items-center justify-between gap-3 rounded-(--radius-box) border p-3 text-sm" role="status" data-testid="bind-conflict">
              <span>{t("node.bind.conflict")}</span>
              <Button
                size="sm"
                variant="secondary"
                onPress={() => {
                  take(server);
                  form.clear();
                }}
              >
                {t("node.bind.useServer")}
              </Button>
            </div>
          ) : null}
          <FormError error={form.formError} onRetry={() => keepFocus(() => submit())} />
          <OfflineNotice />
          <div className="flex flex-wrap justify-end gap-2">
            <Button
              variant="tertiary"
              isDisabled={!dirty || pending}
              onPress={() => {
                form.clear();
                take(base);
              }}
            >
              {a("settings.discard")}
            </Button>
            <PrimaryButton type="submit" isPending={pending} isDisabled={!dirty || conflict || form.retryIn > 0}>
              {form.retryIn > 0 ? a("settings.retryIn", {seconds: form.retryIn}) : t("node.bind.submit")}
            </PrimaryButton>
          </div>
        </AuthForm>
      )}
    </NodeCard>
  );
}

/** The old advertised addresses of this node and the day each is safe to give to anyone else (SC 8a.4, Addresses given up). */
function OldAddresses({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const given = useAddressesGivenUp();
  const mine = given.data?.filter((r) => r.node_id === node.id) ?? [];
  return (
    <NodeCard title={t("node.addressesTab.old.title")} description={t("node.addressesTab.old.text")} testId="addresses-old" className="lg:col-span-2">
      {given.isPending ? <BlockSkeleton height="h-12" label={t("node.addressesTab.old.loading")} /> : null}
      {given.isError ? <SectionError error={given.error} text={t("node.addressesTab.old.error")} onRetry={keepRetry(() => given.refetch())} /> : null}
      {given.data && mine.length === 0 ? <p className="text-muted text-sm">{t("node.addressesTab.old.empty")}</p> : null}
      {mine.length > 0 ? (
        <ul className="flex flex-col gap-2" data-testid="addresses-old-list">
          {mine.map((r) => (
            <li key={`${r.kind}-${r.address}-${r.given_up_at}`} className="flex flex-wrap items-baseline justify-between gap-2 text-sm">
              <span className="flex items-baseline gap-2">
                <Tech>{r.address}</Tech>
                <span className="text-muted text-xs">{t(`givenUp.kind.${r.kind}`)}</span>
              </span>
              <span className="text-muted text-xs">
                {t("node.addressesTab.old.safeFrom")} <time dateTime={r.safe_from}>{format.date(r.safe_from)}</time>
              </span>
            </li>
          ))}
        </ul>
      ) : null}
    </NodeCard>
  );
}

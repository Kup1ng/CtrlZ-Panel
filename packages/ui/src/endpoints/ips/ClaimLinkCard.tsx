"use client";

import {copyPlainText} from "@ctrlz/api-client/clipboard.ts";
import {useClaimLink, useRotateClaimLink} from "@ctrlz/api-client/hooks/clients.ts";
import type {Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Skeleton, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {FormError} from "../../forms/FormError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {CopyBlock} from "../../setup/CopyBlock.tsx";
import {SetupQr} from "../../setup/SetupQr.tsx";
import {TechCopyRow} from "../../data/TechCopyRow.tsx";
import {claimScriptLine} from "./ipModel.ts";

// The claim link of an Endpoint (spec p3 4.6 Screens, 7.5; owner answer 66): the link with Copy and a QR, the one line that says where to open it,
// the script line of a router, and Make link or New link. Only GET claim-link returns the value, so it is read here and never kept after the page.
// New link voids the old value at once and changes no claim; it asks first because the old link, a bookmark or a router's scheduled line, stops.

/** Makes the first link, or a new one. A null address in the answer means this installation has no claim host to serve the link from. */
export function useMakeLink(endpointId: string) {
  const t = useTranslations("endpoints");
  const rotate = useRotateClaimLink();
  async function make(done: string): Promise<boolean> {
    try {
      const link = await rotate.mutateAsync({endpointId});
      if (link.url) {
        toast.success(done);
        return true;
      }
      toast.danger(t("ips.link.noHost"));
    } catch {
      // The error is drawn from `rotate.error` where the button is.
    }
    return false;
  }
  return {make, rotate};
}

export function ClaimLinkCard({endpoint}: {endpoint: Endpoint}) {
  const t = useTranslations("endpoints");
  const link = useClaimLink(endpoint.id);
  const {make, rotate} = useMakeLink(endpoint.id);
  const [confirming, setConfirming] = useState(false);
  const url = link.data?.url ?? null;
  const script = url ? claimScriptLine(url) : null;

  let body;
  if (link.isError && !link.data) body = <SectionError error={link.error} onRetry={() => void link.refetch()} />;
  else if (!link.data)
    body = (
      <div role="status" aria-label={t("ips.link.loading")}>
        <Skeleton aria-hidden className="h-24 w-full rounded-(--radius-box)" />
      </div>
    );
  else if (!url)
    body = (
      <div className="flex flex-col items-start gap-3">
        <p className="text-sm">{t("ips.link.none")}</p>
        <p className="text-muted text-sm">{t("ips.link.noneText")}</p>
        <PrimaryButton isPending={rotate.isPending} aria-label={t("ips.link.makeAria", {name: endpoint.name})} onPress={() => void make(t("ips.link.made"))}>
          <Icon name="link" className="size-4" />
          {t("ips.link.make")}
        </PrimaryButton>
        <FormError error={rotate.error as unknown} />
      </div>
    );
  else
    body = (
      <div className="flex flex-col gap-4">
        <div className="flex flex-wrap items-start gap-4">
          <div className="flex min-w-0 flex-1 basis-72 flex-col gap-3">
            <TechCopyRow label={t("ips.link.label")} value={url} />
            <p className="text-sm">{t("ips.link.instruction")}</p>
            <p className="text-muted text-xs">{t("ips.link.ipv4Note")}</p>
            <p className="text-muted text-xs">{t("ips.link.sharedNote")}</p>
          </div>
          <SetupQr value={url} title={t("ips.link.qrTitle")} size={148} />
        </div>
        {script ? (
          <div className="flex flex-col gap-1">
            <CopyBlock label={t("ips.link.scriptLabel")} text={script} />
            <p className="text-muted text-xs">{t("ips.link.scriptText")}</p>
          </div>
        ) : null}
        <div className="flex flex-col items-start gap-2">
          <Button variant="outline" size="sm" aria-label={t("ips.link.newAria", {name: endpoint.name})} onPress={() => setConfirming(true)}>
            <Icon name="link" className="size-4" />
            {t("ips.link.new")}
          </Button>
        </div>
      </div>
    );

  return (
    <div className="bg-surface flex flex-col gap-3 rounded-(--radius-box) p-4 shadow-surface" data-testid="claim-link-card">
      <h3 className="text-sm font-medium">{t("ips.link.title")}</h3>
      {body}
      {confirming ? <NewLinkDialog endpoint={endpoint} onClose={() => setConfirming(false)} /> : null}
    </div>
  );
}

function NewLinkDialog({endpoint, onClose}: {endpoint: Endpoint; onClose: () => void}) {
  const t = useTranslations("endpoints");
  const c = useTranslations("common");
  const {make, rotate} = useMakeLink(endpoint.id);

  async function submit() {
    if (await make(t("ips.link.renewed"))) onClose();
  }

  return (
    <DialogFrame
      isOpen
      onClose={onClose}
      isLocked={rotate.isPending}
      title={t("ips.link.newTitle", {name: endpoint.name})}
      footer={
        <>
          <Button variant="tertiary" isDisabled={rotate.isPending} onPress={onClose}>
            {c("cancel")}
          </Button>
          <PrimaryButton isPending={rotate.isPending} onPress={() => void submit()}>
            {t("ips.link.newSubmit")}
          </PrimaryButton>
        </>
      }
    >
      <p className="text-sm">{t("ips.link.newText")}</p>
      <FormError error={rotate.error as unknown} onRetry={() => void submit()} />
    </DialogFrame>
  );
}

/** Copies the link itself, for the banner that points a person at it. */
export async function copyClaimLink(url: string, ok: string, failed: string): Promise<void> {
  try {
    await copyPlainText(url);
    toast.success(ok);
  } catch {
    toast.danger(failed);
  }
}

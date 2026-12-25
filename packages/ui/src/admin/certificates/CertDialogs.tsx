"use client";

import type {WebHostView} from "@ctrlz/api-client/admin/hooks/domain.ts";
import {useRetireOpsCertificate, useRevokeCertificate, type CertificateRow, type RevokeReason} from "@ctrlz/api-client/admin/hooks/ops.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Description, Label, Radio, RadioGroup, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {ActionDialog} from "../nodes/ActionDialog.tsx";
import {retireLeaves, revokeReasons, revokeTakes} from "./certParts.ts";
import {chosenId, servedHostsOf} from "./webParts.ts";

// p6-ops 10.2, the two confirms of the Certificates page. Revoke asks for the reason, lists EVERY row the reason takes (a key compromise takes the
// whole holder's rows, 5.5: every wildcard row of every zone, or every panel and admin row) and says to revoke a stolen node first, because the
// new key is sealed to each node that is active then. Retire says what is left when the row goes: another valid row, the zone's private CA, or a
// host with no row. The page lists the rows the dialog works from, so the dialog never shows a row the admin cannot see.

export function RevokeDialog({row, rows, onClose}: {row: CertificateRow | null; rows: readonly CertificateRow[]; onClose: () => void}) {
  const t = useTranslations("ops");
  const revoke = useRevokeCertificate();
  const [last, setLast] = useState<CertificateRow | null>(null);
  const [reason, setReason] = useState<RevokeReason>("superseded");
  if (row && row !== last) {
    // A new row starts from its own first reason, so the one an earlier row had chosen never carries over (adjusting state while rendering).
    setLast(row);
    setReason(revokeReasons(row)[0]!);
  }
  const shown = row ?? last;
  return (
    <ActionDialog
      open={row !== null}
      onClose={onClose}
      status="danger"
      icon={<Icon name="warning" className="size-5" />}
      title={t("certs.revoke.title")}
      confirmLabel={t("certs.revoke.confirm")}
      run={() => revoke.mutateAsync({id: row!.id, reason})}
      onDone={() => toast.success(t("certs.revoke.asked"))}
      testId="cert-revoke-confirm"
    >
      {shown ? <RevokeBody row={shown} rows={rows} reason={reason} onReason={setReason} /> : null}
    </ActionDialog>
  );
}

function RevokeBody({row, rows, reason, onReason}: {row: CertificateRow; rows: readonly CertificateRow[]; reason: RevokeReason; onReason: (reason: RevokeReason) => void}) {
  const t = useTranslations("ops");
  const reasons = revokeReasons(row);
  const taken = revokeTakes(rows, row, reason);
  return (
    <div className="flex flex-col gap-3">
      <p className="text-sm">{t("certs.revoke.text")}</p>
      {row.source === "uploaded" ? <p className="text-muted text-xs">{t("certs.revoke.uploadedNote")}</p> : null}
      <RadioGroup name="reason" value={reason} onChange={(next) => onReason(next as RevokeReason)} data-testid="revoke-reason">
        <Label>{t("certs.revoke.reason.label")}</Label>
        {reasons.map((r) => (
          <Radio key={r} value={r}>
            <Radio.Control>
              <Radio.Indicator />
            </Radio.Control>
            <Radio.Content>
              <Label>{t(`certs.revoke.reason.${r}.title`)}</Label>
              <Description>{t(`certs.revoke.reason.${r}.text`)}</Description>
            </Radio.Content>
          </Radio>
        ))}
      </RadioGroup>
      <div className="flex flex-col gap-1" data-testid="revoke-takes">
        <p className="text-sm font-medium">{t("certs.revoke.takes", {count: taken.length})}</p>
        <ul className="flex flex-col gap-1">
          {taken.map((r) => (
            <li key={r.id} className="text-xs" data-testid={`revoke-takes-${r.id}`}>
              {t(`certs.cards.${r.kind}.title` as never)} · {t(`certs.source.${r.source}`)} · <Tech>{r.names.join(", ")}</Tech>
            </li>
          ))}
        </ul>
      </div>
      {reason === "key_compromise" ? (
        <p className="text-sm" data-testid="revoke-stolen-node">
          {t("certs.revoke.stolenNode")}{" "}
          <Link href="/runbook#compromise" className="underline underline-offset-2">
            {t("certs.revoke.runbook")}
          </Link>
        </p>
      ) : null}
    </div>
  );
}

export function RetireDialog({row, rows, now, web, onClose}: {row: CertificateRow | null; rows: readonly CertificateRow[]; now: number; web: readonly WebHostView[] | undefined; onClose: () => void}) {
  const t = useTranslations("ops");
  const retire = useRetireOpsCertificate();
  const [last, setLast] = useState<CertificateRow | null>(null);
  if (row && row !== last) setLast(row);
  const shown = row ?? last;
  const leaves = shown ? retireLeaves(rows, shown, now) : "other_row";
  // Retiring the chosen row ends the choice with it (p6-ops 5.11 item 3).
  const isChosen = shown?.kind === "panel" || shown?.kind === "admin" ? chosenId(servedHostsOf(web, shown.kind)) === shown.id : false;
  return (
    <ActionDialog
      open={row !== null}
      onClose={onClose}
      status="danger"
      icon={<Icon name="trash" className="size-5" />}
      title={t("certs.retire.title")}
      confirmLabel={t("certs.retire.confirm")}
      run={() => retire.mutateAsync(row!.id)}
      onDone={() => toast.success(t("certs.retire.done"))}
      testId="cert-retire-confirm"
    >
      <p className="text-sm">{t("certs.retire.text")}</p>
      <p className="text-sm" data-testid="retire-leaves" data-leaves={leaves}>
        {t(`certs.retire.leaves.${leaves}`)}
      </p>
      {isChosen ? (
        <p className="text-sm" data-testid="retire-chosen">
          {t("certs.retire.chosen")}
        </p>
      ) : null}
      {shown ? (
        <p className="text-muted text-xs">
          <Tech>{shown.names.join(", ")}</Tech>
        </p>
      ) : null}
    </ActionDialog>
  );
}

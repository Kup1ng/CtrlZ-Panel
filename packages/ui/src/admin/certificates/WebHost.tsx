"use client";

import type {WebCertificate, WebHostView} from "@ctrlz/api-client/admin/hooks/domain.ts";
import {useAutomaticCertificate, type AcmeOrderRow, type AcmeSettings, type CertificateRow} from "@ctrlz/api-client/admin/hooks/ops.ts";
import type {AcmeHostView} from "@ctrlz/api-client/admin/hooks/opsTypes.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Chip, Disclosure, Switch, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState, type ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {PlainCopyButton} from "../nodes/PlainCopyButton.tsx";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {errorKey} from "../updates/opsParts.ts";
import {useNow} from "../updates/useNow.ts";
import {covers, hostSteps} from "./certParts.ts";
import {useAcmeWrite} from "./useAcmeWrite.ts";
import {caaState, cnameState, parseCaa, setupDone, setupHostsOf, switchBlock, type CnameState, type Renewal, type WebKind} from "./webParts.ts";

// p6-ops 5.11 item 10: what the panel and admin cards add. Which certificate each host serves and why, what waits for the server's next run,
// when the next renewal is, and the records at the domain registrar step by step: the CAA records, only then the CNAME, then the switch.

/** The apply run by hand, on the server of a release install; the hourly timer does the same. */
export const CERTS_APPLY_COMMAND = "sudo sh /opt/ctrlz/current/scripts/domain-apply.sh --certs-only";

/** For each host: what it serves now and why, and what takes over at the next run. */
export function ServedList({views}: {views: readonly WebHostView[]}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const when = (c: WebCertificate) => ({date: c.not_after ? format.date(c.not_after) : ""});
  return (
    <dl className="flex flex-col gap-3">
      {views.map((view) => (
        <div key={view.kind} className="flex min-w-0 flex-col gap-0.5" data-testid={`web-served-${view.kind}`} data-why={view.served.why} data-waiting={view.waiting?.why}>
          <dt className="text-muted text-xs">
            <Tech className="[overflow-wrap:anywhere]">{view.host}</Tech>
          </dt>
          <dd className="text-sm">{t(`certs.web.served.${view.served.why}`, when(view.served))}</dd>
          {view.waiting ? <dd className="text-sm text-(--warning-text)">{t(`certs.web.waiting.${view.waiting.why}`, when(view.waiting))}</dd> : null}
        </div>
      ))}
    </dl>
  );
}

export function ServedNow({kind, views, rows, chosen}: {kind: WebKind; views: readonly WebHostView[]; rows: readonly CertificateRow[]; chosen: string | undefined}) {
  const t = useTranslations("ops");
  const errorText = useErrorText();
  const automatic = useAutomaticCertificate();
  const {send, pending} = useCheckedWrite();
  const row = rows.find((r) => r.id === chosen);
  const claim = views.find((v) => v.kind === "claim")?.host;

  async function back() {
    try {
      let serves: string | undefined;
      await send(async () => {
        serves = (await automatic.mutateAsync(kind)).certificate_id;
      });
      // Clearing the choice can leave an uploaded row in force: it serves while it ends last (item 3).
      const stays = rows.find((r) => r.id === serves)?.source === "uploaded";
      toast.success(t(stays ? "certs.web.automaticStays" : "certs.web.automaticDone"));
    } catch (error) {
      if (!isHandledError(error)) toast.danger(errorText(error));
    }
  }

  if (views.length === 0) return null;
  return (
    <section className="border-separator flex flex-col gap-3 border-t pt-4" data-testid={`web-now-${kind}`}>
      <h3 className="text-sm font-medium">{t("certs.web.servedTitle")}</h3>
      <ServedList views={views} />
      {chosen ? (
        <div className="flex flex-col items-start gap-2">
          <p className="text-muted text-xs">{t("certs.web.chosenNote")}</p>
          {claim && row && !covers(row.names, claim) ? (
            <p className="text-xs" data-testid={`web-claim-uncovered-${kind}`}>
              {t("certs.web.claimUncovered")}
            </p>
          ) : null}
          <Button size="sm" variant="secondary" isPending={pending} isDisabled={pending} onPress={() => void back()} data-testid={`web-automatic-${kind}`}>
            {t("certs.web.automatic")}
          </Button>
        </div>
      ) : views.some((v) => v.served.why === "uploaded") ? (
        <p className="text-muted text-xs">{t("certs.web.uploadedNote")}</p>
      ) : null}
      {views.some((v) => v.waiting) ? (
        <div className="flex flex-col items-start gap-2" data-testid={`web-apply-${kind}`}>
          <p className="text-muted text-xs">{t("certs.web.applyText")}</p>
          <Tech className="bg-default block max-w-full select-all rounded-(--radius-box) px-2 py-1.5 text-xs [overflow-wrap:anywhere]">{CERTS_APPLY_COMMAND}</Tech>
          <PlainCopyButton text={CERTS_APPLY_COMMAND} label={t("certs.web.copyCommand")} />
        </div>
      ) : null}
    </section>
  );
}

/** The state of the last order, and when the next one is. */
export function RenewalFacts({kind, latest, renewal}: {kind: WebKind; latest: AcmeOrderRow | undefined; renewal: Renewal | null}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  // A failed order is already said on the card, with its detail; a held one is queued and says here why it waits.
  const held = latest && latest.state !== "failed" ? errorKey(latest.error_code) : null;
  return (
    <div className="flex flex-col gap-1 text-sm" data-testid={`web-renewal-${kind}`} data-renewal={renewal?.state}>
      <p data-testid={`web-last-${kind}`}>
        {latest ? t("certs.web.lastIssue", {state: t(`orders.state.${latest.state}`), when: format.relative(latest.created_at)}) : t("certs.web.noIssue")}
      </p>
      {held ? <p className="text-(--warning-text)">{t(held as never)}</p> : null}
      {renewal ? (
        <p className="text-muted">
          {renewal.state === "at" ? t("certs.web.renewal.at", {date: format.date(renewal.at)}) : t(`certs.web.renewal.${renewal.state}`)}
        </p>
      ) : null}
    </div>
  );
}

const MARK = {seen: {color: "success", icon: "check"}, stale: {color: "warning", icon: "warning"}, not_seen: {color: "default", icon: "info"}, other: {color: "danger", icon: "warning"}} as const;

function OtherCname({host}: {host: string}) {
  const t = useTranslations("ops");
  return <p className="text-sm text-(--warning-text)">{t("acme.hosts.cnameOther", {host})}</p>;
}

/** Seen or not seen, and when the panel last looked. */
function SeenMark({state, seenAt, checkedAt, testId}: {state: CnameState; seenAt: string | undefined; checkedAt: string | undefined; testId: string}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const look = MARK[state];
  return (
    <p className="flex flex-wrap items-center gap-2 text-xs" data-testid={testId} data-mark={state}>
      <Chip size="sm" variant="soft" color={look.color}>
        <Icon name={look.icon} className="size-3.5" />
        <Chip.Label>{t(`acme.hosts.mark.${state}`)}</Chip.Label>
      </Chip>
      <span className="text-muted">
        {state === "not_seen" || state === "other"
          ? checkedAt
            ? t("acme.hosts.checked", {when: format.relative(checkedAt)})
            : t("acme.hosts.notChecked")
          : t(state === "stale" ? "acme.hosts.caaStale" : "acme.hosts.seenWhen", {when: format.relative(seenAt!)})}
      </span>
    </p>
  );
}

/** One field of a record as a registrar's form asks for it, with its own copy button when it is something to paste. */
function Field({label, value, copy}: {label: string; value: string; copy?: string}) {
  return (
    <div className="flex min-w-0 items-center justify-between gap-2">
      <dl className="flex min-w-0 flex-col gap-0.5">
        <dt className="text-muted text-xs">{label}</dt>
        <dd className="min-w-0">
          <Tech className="select-all text-xs [overflow-wrap:anywhere]">{value}</Tech>
        </dd>
      </dl>
      {copy ? <PlainCopyButton text={value} label={copy} /> : null}
    </div>
  );
}

const RecordBox = ({children, testId}: {children: ReactNode; testId: string}) => (
  <li className="bg-surface-secondary flex flex-col gap-2 rounded-(--radius-box) p-3" data-testid={testId}>
    {children}
  </li>
);

function CaaRecords({host}: {host: AcmeHostView}) {
  const t = useTranslations("ops");
  return (
    <ul className="flex flex-col gap-2">
      {host.caa.map((record) => {
        const fields = parseCaa(record);
        return (
          <RecordBox key={record} testId="web-caa-record">
            {fields ? (
              <>
                <Field label={t("acme.hosts.field.name")} value={host.host} copy={t("acme.hosts.copy.caaName", {host: host.host, tag: fields.tag})} />
                <div className="flex flex-wrap gap-x-6 gap-y-1">
                  <Field label={t("acme.hosts.field.type")} value="CAA" />
                  <Field label={t("acme.hosts.field.flag")} value={fields.flag} />
                  <Field label={t("acme.hosts.field.tag")} value={fields.tag} />
                </div>
                <Field label={t("acme.hosts.field.value")} value={fields.value} copy={t("acme.hosts.copy.caaValue", {host: host.host, tag: fields.tag})} />
              </>
            ) : (
              <Field label={t("acme.hosts.field.record")} value={record} copy={t("acme.hosts.copy.caaValue", {host: host.host, tag: "CAA"})} />
            )}
          </RecordBox>
        );
      })}
    </ul>
  );
}

function HostName({kind, host}: {kind: AcmeHostView["kind"]; host: string}) {
  const t = useTranslations("ops");
  return (
    <p className="flex flex-wrap items-baseline gap-x-2 text-sm font-medium">
      {t(`acme.hosts.${kind}`)}
      <Tech className="text-muted text-xs font-normal [overflow-wrap:anywhere]">{host}</Tech>
    </p>
  );
}

function Step({title, text, children, testId}: {title: string; text: string; children: ReactNode; testId: string}) {
  return (
    <li className="flex flex-col gap-3" data-testid={testId}>
      <div className="flex flex-col gap-1">
        <h4 className="text-sm font-medium">{title}</h4>
        <p className="text-muted text-xs">{text}</p>
      </div>
      {children}
    </li>
  );
}

export function WebSetup({kind, settings, onSettings}: {kind: WebKind; settings: AcmeSettings; onSettings: () => void}) {
  const t = useTranslations("ops");
  const format = useAppFormat();
  const now = useNow();
  const {change, pending} = useAcmeWrite(settings);
  const hosts = setupHostsOf(settings, kind);
  const done = setupDone(kind, settings, now);
  // Open while something is left to do, until the admin folds or unfolds it.
  const [picked, setPicked] = useState<boolean | null>(null);
  const open = picked ?? !done;

  const on = kind === "panel" ? settings.auto_panel : settings.auto_admin;
  const otherOn = kind === "panel" ? settings.auto_admin : settings.auto_panel;
  const block = switchBlock(kind, settings, now);
  const withRecords = hosts.filter((h) => hostSteps(h, settings).showCaa);

  return (
    <Disclosure isExpanded={open} onExpandedChange={setPicked} className="border-separator border-t pt-4">
      <Disclosure.Heading>
        <Button slot="trigger" variant="tertiary" size="sm" className="w-full justify-between" data-testid={`web-setup-${kind}`} data-done={done ? "yes" : "no"}>
          <span className="flex items-center gap-2">
            <Icon name={done ? "check" : "info"} className="size-4" />
            {t("acme.hosts.title")}
          </span>
          <Disclosure.Indicator />
        </Button>
      </Disclosure.Heading>
      <Disclosure.Content>
        <Disclosure.Body className="flex flex-col gap-4 pt-3">
          <p className="text-muted text-xs">{done ? t("acme.hosts.done") : t("acme.hosts.text")}</p>
          {settings.ca !== "letsencrypt" ? (
            <p className="text-sm" data-testid="acme-hosts-ca">
              {t("acme.hosts.onlyLetsEncrypt")}
            </p>
          ) : null}
          <ol className="flex flex-col gap-6">
            <Step title={t("acme.hosts.caaTitle")} text={t("acme.hosts.caaText")} testId={`web-step-caa-${kind}`}>
              {withRecords.length === 0 ? (
                <p className="text-sm" data-testid={`web-needs-account-${kind}`}>
                  {t("acme.hosts.needsAccount")}{" "}
                  <Button size="sm" variant="ghost" className="h-auto p-0 text-sm underline" onPress={onSettings}>
                    {t("certs.block.openSettings")}
                  </Button>
                </p>
              ) : (
                <>
                  {withRecords.map((h) => (
                    <div key={h.kind} className="flex flex-col gap-2" data-testid={`acme-caa-${h.kind}`}>
                      <HostName kind={h.kind} host={h.host} />
                      <CaaRecords host={h} />
                      <SeenMark state={caaState(h.caa_seen_at, now)} seenAt={h.caa_seen_at} checkedAt={h.checked_at} testId={`acme-caa-status-${h.kind}`} />
                    </div>
                  ))}
                  <p className="text-muted text-xs">{t("acme.hosts.nameHint")}</p>
                </>
              )}
            </Step>
            <Step title={t("acme.hosts.cnameTitle")} text={t("acme.hosts.cnameText")} testId={`web-step-cname-${kind}`}>
              {hosts.map((h) =>
                hostSteps(h, settings).showCname && h.cname ? (
                  <div key={h.kind} className="flex flex-col gap-2" data-testid={`acme-cname-${h.kind}`}>
                    <HostName kind={h.kind} host={h.host} />
                    <ul>
                      <RecordBox testId="web-cname-record">
                        <Field label={t("acme.hosts.field.name")} value={h.cname.name} copy={t("acme.hosts.copy.cnameName", {host: h.host})} />
                        <Field label={t("acme.hosts.field.type")} value="CNAME" />
                        <Field label={t("acme.hosts.field.target")} value={h.cname.target} copy={t("acme.hosts.copy.cnameTarget", {host: h.host})} />
                      </RecordBox>
                    </ul>
                    <SeenMark state={cnameState(h)} seenAt={h.cname_seen_at} checkedAt={h.checked_at} testId={`acme-cname-status-${h.kind}`} />
                    {h.cname_other ? <OtherCname host={h.host} /> : null}
                  </div>
                ) : (
                  <div key={h.kind} className="flex flex-col gap-1" data-testid={`web-cname-wait-${h.kind}`}>
                    <HostName kind={h.kind} host={h.host} />
                    {/* A CNAME that stands is the danger exactly when the CAA records are not seen, so it is said here too, one to our own zone
                        as much as a stray one: the way back of the guide removes the CAA records only once no card shows a CNAME. */}
                    {cnameState(h) === "not_seen" ? null : (
                      <SeenMark state={cnameState(h)} seenAt={h.cname_seen_at} checkedAt={h.checked_at} testId={`acme-cname-status-${h.kind}`} />
                    )}
                    {/* "Do not add it before" would read as if none stood, so a CNAME to the zone has its own line. */}
                    {cnameState(h) === "seen" ? (
                      <p className="text-sm text-(--warning-text)">{t("acme.hosts.cnameStands", {host: h.host})}</p>
                    ) : (
                      <p className="text-muted text-xs">{t("acme.hosts.cnameWait")}</p>
                    )}
                    {h.cname_other ? <OtherCname host={h.host} /> : null}
                  </div>
                ),
              )}
            </Step>
            <Step title={t("acme.hosts.switchTitle")} text={t("acme.hosts.switchText", {hosts: format.list(hosts.map((h) => h.host))})} testId={`web-step-switch-${kind}`}>
              <div className="flex items-center justify-between gap-3">
                <span className="text-sm">{t("acme.hosts.auto", {host: t(`acme.hosts.${kind}`)})}</span>
                {/* The route refuses an ON without Let's Encrypt (\`caa_ca\`) or without the sightings (\`caa_not_seen\`); an OFF is always open. */}
                <Switch
                  aria-label={t("acme.hosts.auto", {host: t(`acme.hosts.${kind}`)})}
                  isSelected={on}
                  isDisabled={pending || (!on && block !== null)}
                  onChange={(next) => void change(kind === "panel" ? {auto_panel: next} : {auto_admin: next})}
                  data-testid={`acme-auto-${kind}`}
                >
                  <Switch.Content>
                    <Switch.Control>
                      <Switch.Thumb />
                    </Switch.Control>
                  </Switch.Content>
                </Switch>
              </div>
              {!on && block ? (
                <p className="text-muted text-xs" data-testid={`web-switch-block-${kind}`} data-block={block.why}>
                  {block.why === "caa_not_seen" ? t("acme.hosts.block.caa_not_seen", {hosts: format.list(block.hosts)}) : t(`acme.hosts.block.${block.why}`)}
                </p>
              ) : null}
              {!on && otherOn ? (
                <p className="text-sm text-(--warning-text)" data-testid={`web-other-off-${kind}`}>
                  {t("acme.hosts.otherOff")}
                </p>
              ) : null}
            </Step>
          </ol>
        </Disclosure.Body>
      </Disclosure.Content>
    </Disclosure>
  );
}

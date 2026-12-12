"use client";

import {
  FEEDBACK_KINDS,
  FEEDBACK_STATUSES,
  useAdminFeedback,
  useAdminFeedbackItem,
  useReplyFeedback,
  useSetFeedbackStatus,
  type AdminFeedbackRow,
  type FeedbackFilter,
  type FeedbackKind,
  type FeedbackStatus,
} from "@ctrlz/api-client/admin/hooks/feedback.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Alert, Button, Chip, Description, FieldError, Label, TextArea, TextField} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {useSearchParams} from "next/navigation";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {DialogFrame} from "../../dialog/DialogFrame.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {SectionError} from "../../feedback/SectionError.tsx";
import {cleanMultiline} from "../../forms/invisible.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {PlainCopyButton} from "../nodes/PlainCopyButton.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {keepFocus, keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {hasContext, REPLY_MAX, replyProblem, statusMoves} from "./feedbackParts.ts";

// p7-admin-ops 8.2: the inbox of the messages the users send (a false positive or negative with the context they agreed to send, a request, a contact). A row holds the first
// 200 characters; the item holds the whole message and its context (the domain is `reported_domain`, never `domain`, D19) with a link to the user and to the catalog. The
// status and a reply each name the `updated_at` the page read: another admin's move in between is 409 `conflict`, the item is read again and the admin decides again.

const ANY = "any";
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const STATUS_COLOR = {new: "accent", read: "default", replied: "success", closed: "default"} as const;

export function FeedbackPage() {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const params = useSearchParams();
  const tenant = params.get("tenant") ?? "";
  const [kind, setKind] = useState<FeedbackKind | typeof ANY>(ANY);
  const [status, setStatus] = useState<FeedbackStatus | typeof ANY>(ANY);
  const filter: FeedbackFilter = {...(kind !== ANY ? {kind} : {}), ...(status !== ANY ? {status} : {}), ...(UUID.test(tenant) ? {tenant_id: tenant} : {})};
  const list = useAdminFeedback(filter);
  const grid = gridState(list);
  const [open, setOpen] = useState<{tenantId: string; id: string} | null>(null);

  const columns = useMemo<DataGridColumn<AdminFeedbackRow>[]>(
    () => [
      {
        id: "message",
        isRowHeader: true,
        header: t("feedback.columns.message"),
        minWidth: 300,
        cell: (f) => (
          <Button variant="ghost" size="sm" className="h-auto min-h-0 max-w-full justify-start text-start whitespace-normal" onPress={() => setOpen({tenantId: f.tenant_id, id: f.id})} data-testid={`feedback-open-${f.id}`}>
            <bdi dir="auto" className="line-clamp-2 [overflow-wrap:anywhere]">
              {f.excerpt}
            </bdi>
          </Button>
        ),
      },
      {id: "kind", header: t("feedback.columns.kind"), minWidth: 150, cell: (f) => <span className="text-sm">{t(`feedback.kind.${f.kind}`)}</span>},
      {
        id: "status",
        header: t("feedback.columns.status"),
        minWidth: 120,
        cell: (f) => (
          <Chip size="sm" variant="soft" color={STATUS_COLOR[f.status]} data-status={f.status}>
            <Chip.Label>{t(`feedback.status.${f.status}`)}</Chip.Label>
          </Chip>
        ),
      },
      {id: "created", header: t("feedback.columns.created"), minWidth: 160, cell: (f) => <span className="text-muted text-sm">{format.dateTime(f.created_at)}</span>},
    ],
    [t, format],
  );

  return (
    <>
      <PageHeader icon="sms" title={t("feedback.title")} subtitle={t("feedback.subtitle")} />
      <div className="mb-4 flex flex-wrap items-end gap-3" role="group" aria-label={t("feedback.filters.label")} data-testid="feedback-filters">
        <div className="min-w-44">
          <FieldSelect
            name="kind"
            label={t("feedback.filters.kind")}
            value={kind}
            onChange={(next) => setKind(next as FeedbackKind | typeof ANY)}
            options={[{id: ANY, label: t("feedback.filters.any"), textValue: t("feedback.filters.any")}, ...FEEDBACK_KINDS.map((id) => ({id, label: t(`feedback.kind.${id}`), textValue: t(`feedback.kind.${id}`)}))]}
          />
        </div>
        <div className="min-w-44">
          <FieldSelect
            name="status"
            label={t("feedback.filters.status")}
            value={status}
            onChange={(next) => setStatus(next as FeedbackStatus | typeof ANY)}
            options={[{id: ANY, label: t("feedback.filters.any"), textValue: t("feedback.filters.any")}, ...FEEDBACK_STATUSES.map((id) => ({id, label: t(`feedback.status.${id}`), textValue: t(`feedback.status.${id}`)}))]}
          />
        </div>
        {filter.tenant_id ? (
          <Link href="/feedback" className="text-sm underline underline-offset-2" data-testid="feedback-clear-tenant">
            {t("feedback.filters.clearTenant")}
          </Link>
        ) : null}
      </div>
      <PagedGrid
        {...grid}
        label={t("feedback.gridLabel")}
        columns={columns}
        getRowId={(f) => `${f.tenant_id}:${f.id}`}
        minWidth="min-w-[44rem]"
        empty={{icon: "sms", title: t("feedback.empty.title"), description: t("feedback.empty.text")}}
      />
      {open ? <FeedbackItem tenantId={open.tenantId} id={open.id} onClose={() => setOpen(null)} /> : null}
    </>
  );
}

function FeedbackItem({tenantId, id, onClose}: {tenantId: string; id: string; onClose: () => void}) {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const errorText = useErrorText();
  const item = useAdminFeedbackItem(tenantId, id);
  const setStatus = useSetFeedbackStatus(tenantId, id);
  const reply = useReplyFeedback(tenantId, id);
  const {send, pending} = useCheckedWrite();
  const [text, setText] = useState("");
  const [error, setError] = useState<unknown>(null);
  const [sent, setSent] = useState(false);
  const data = item.data;

  async function run(action: () => Promise<unknown>, after?: () => void) {
    setError(null);
    setSent(false);
    try {
      await send(action);
      after?.();
    } catch (failure) {
      // A 409 means the item moved under the admin: it is read again, so the buttons below are the new state's.
      if (hasCode(failure, "conflict")) void item.refetch();
      if (!isHandledError(failure)) setError(failure);
    }
  }

  const problem = replyProblem(text);

  return (
    <DialogFrame isOpen onClose={onClose} isLocked={pending} isDirty={text.trim() !== ""} title={t("feedback.item.title")} className="max-w-2xl">
      {item.isPending ? (
        <BlockSkeleton height="h-40" />
      ) : !data ? (
        <SectionError error={item.error} onRetry={keepRetry(() => item.refetch())} />
      ) : (
        <div className="flex flex-col gap-4" data-testid="feedback-item" data-status={data.status}>
          <p className="flex flex-wrap items-center gap-2 text-sm">
            <Chip size="sm" variant="soft" color={STATUS_COLOR[data.status]}>
              <Chip.Label>{t(`feedback.status.${data.status}`)}</Chip.Label>
            </Chip>
            <span>{t(`feedback.kind.${data.kind}`)}</span>
            <span className="text-muted">{format.dateTime(data.created_at)}</span>
          </p>
          <bdi dir="auto" className="block text-sm whitespace-pre-line [overflow-wrap:anywhere]" data-testid="feedback-body">
            {data.body}
          </bdi>
          {hasContext(data.context) ? (
            <dl className="bg-default/40 flex flex-col gap-1 rounded-(--radius-box) p-3 text-sm" data-testid="feedback-context">
              {data.context?.reported_domain ? (
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <dt className="text-muted text-xs">{t("feedback.item.domain")}</dt>
                  <dd className="flex items-center gap-2">
                    <Tech>{data.context.reported_domain}</Tech>
                    <PlainCopyButton text={data.context.reported_domain} label={t("feedback.item.copyDomain")} />
                  </dd>
                </div>
              ) : null}
              {data.context?.action ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-muted text-xs">{t("feedback.item.action")}</dt>
                  <dd>{t(`feedback.action.${data.context.action}`)}</dd>
                </div>
              ) : null}
              {data.context?.stage !== undefined ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-muted text-xs">{t("feedback.item.stage")}</dt>
                  <dd>{format.number(data.context.stage)}</dd>
                </div>
              ) : null}
              {data.context?.ref ? (
                <div className="flex justify-between gap-2">
                  <dt className="text-muted text-xs">{t("feedback.item.ref")}</dt>
                  <dd>
                    <Tech className="text-xs">{data.context.ref}</Tech>
                  </dd>
                </div>
              ) : null}
            </dl>
          ) : null}
          <p className="flex flex-wrap gap-3 text-sm">
            <Link href={`/users/${data.tenant_id}`} className="underline underline-offset-2" data-testid="feedback-user-link">
              {t("feedback.item.user")}
            </Link>
            {data.context?.reported_domain ? (
              <Link href="/catalog" className="underline underline-offset-2" data-testid="feedback-catalog-link">
                {t("feedback.item.catalog")}
              </Link>
            ) : null}
          </p>
          {data.admin_reply ? (
            <section className="border-default flex flex-col gap-1 border-s-2 ps-3" data-testid="feedback-reply-shown">
              <span className="text-muted text-xs">{t("feedback.item.replied", {at: data.replied_at ? format.dateTime(data.replied_at) : ""})}</span>
              <bdi dir="auto" className="text-sm whitespace-pre-line [overflow-wrap:anywhere]">
                {data.admin_reply}
              </bdi>
            </section>
          ) : null}
          <div className="flex flex-wrap gap-2">
            {statusMoves(data.status).map((move) => (
              <Button
                key={move}
                size="sm"
                variant="secondary"
                isDisabled={pending}
                // The button that was pressed leaves with the old status (Close is not offered to a closed item), so the focus is given back to the dialog, or Escape would reach <body> and not close it.
                onPress={() => keepFocus(() => run(() => setStatus.mutateAsync({status: move, updated_at: data.updated_at})))}
                data-testid={`feedback-move-${move}`}
              >
                {t(`feedback.item.move.${data.status === "closed" ? "reopen" : move}`)}
              </Button>
            ))}
          </div>
          <TextField fullWidth variant="secondary" name="reply" value={text} isDisabled={pending} isInvalid={problem === "too_long"} onChange={(v) => { setSent(false); setText(v.slice(0, REPLY_MAX * 2)); }}>
            <Label>{t("feedback.item.reply")}</Label>
            <TextArea rows={4} data-testid="feedback-reply" />
            <Description>{t("feedback.item.replyHint")}</Description>
            <FieldError>{problem === "too_long" ? t("feedback.item.replyLong", {max: REPLY_MAX}) : null}</FieldError>
          </TextField>
          {error ? (
            <p role="alert" className="text-sm text-(--danger-text)" data-testid="feedback-error">
              {hasCode(error, "conflict") ? t("feedback.item.conflict") : errorText(error)}
            </p>
          ) : null}
          {sent ? (
            <Alert status="success" data-testid="feedback-sent">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description>{t("feedback.item.sent")}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          <div className="flex justify-end">
            <PrimaryButton
              isPending={pending}
              isDisabled={problem !== null}
              onPress={() =>
                void run(
                  () => reply.mutateAsync({text: cleanMultiline(text), updated_at: data.updated_at}),
                  () => {
                    setText("");
                    setSent(true);
                  },
                )
              }
              data-testid="feedback-send"
            >
              {t("feedback.item.send")}
            </PrimaryButton>
          </div>
        </div>
      )}
    </DialogFrame>
  );
}

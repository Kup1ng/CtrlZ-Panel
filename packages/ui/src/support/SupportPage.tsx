"use client";

import {useFeedbackItems, type FeedbackItem} from "@ctrlz/api-client/hooks/feedbackItems.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, Card, Chip} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {SectionEmpty} from "../feedback/SectionEmpty.tsx";
import {SectionError} from "../feedback/SectionError.tsx";
import {LoadingBlock} from "../forms/LoadingBlock.tsx";
import {PrimaryButton} from "../forms/PrimaryButton.tsx";
import {FeedbackDialog, type FeedbackMessageKind} from "../shell/FeedbackDialog.tsx";
import {PageHeader} from "../shell/PageHeader.tsx";
import {excerpt, hasReply, statusTone} from "./supportParts.ts";

// p7-admin-ops 8.2, the tenant side: `/support`, reached from the logo menu. The user's own messages with their state and the owner's reply, and "New message" for a feature
// request or a contact (the dialog of the logo menu). The reply is the owner's own words, so it is shown as written (`dir="auto"`, line breaks kept) and never as markup.
// A closed or replied message goes 365 days after its last change, so the list is short by itself.

export function SupportPage() {
  const t = useTranslations("account");
  const items = useFeedbackItems();
  const [kind, setKind] = useState<FeedbackMessageKind | null>(null);
  const rows = items.data?.pages.flatMap((p) => p.items) ?? [];

  return (
    <>
      <PageHeader icon="sms" title={t("support.title")} subtitle={t("support.subtitle")} />
      <div className="mb-4 flex flex-wrap gap-2" data-testid="support-actions">
        <PrimaryButton onPress={() => setKind("feature")} data-testid="support-new-feature">
          <Icon name="plus" className="size-4" />
          {t("support.newFeature")}
        </PrimaryButton>
        <Button variant="secondary" onPress={() => setKind("contact")} data-testid="support-new-contact">
          <Icon name="sms" className="size-4" />
          {t("support.newContact")}
        </Button>
      </div>
      {items.isPending ? (
        <div className="w-full max-w-3xl">
          <LoadingBlock rows={3} />
        </div>
      ) : items.error && rows.length === 0 ? (
        <SectionError error={items.error} onRetry={() => void items.refetch()} />
      ) : rows.length === 0 ? (
        <SectionEmpty icon="inbox" title={t("support.empty.title")} description={t("support.empty.text")} size="md" />
      ) : (
        <div className="flex w-full max-w-3xl flex-col gap-4 pb-8">
          <ul className="flex flex-col gap-3" aria-label={t("support.listLabel")} data-testid="support-list">
            {rows.map((item) => (
              <li key={item.id}>
                <MessageCard item={item} />
              </li>
            ))}
          </ul>
          {items.error ? (
            <p role="alert" className="text-sm text-(--danger-text)">
              {t("support.loadFailed")}
            </p>
          ) : null}
          {items.hasNextPage ? (
            <Button variant="secondary" className="self-center" isPending={items.isFetchingNextPage} onPress={() => void items.fetchNextPage()} data-testid="support-more">
              {t("support.more")}
            </Button>
          ) : null}
        </div>
      )}
      <FeedbackDialog kind={kind} onClose={() => setKind(null)} />
    </>
  );
}

function MessageCard({item}: {item: FeedbackItem}) {
  const t = useTranslations("account");
  const format = useAppFormat();
  const [open, setOpen] = useState(false);
  const short = excerpt(item.body);
  return (
    <Card className="gap-3 p-4" data-testid={`support-item-${item.id}`} data-status={item.status}>
      <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
        <span className="flex items-center gap-2">
          <span className="font-medium">{t(`support.kind.${item.kind}`)}</span>
          <Chip size="sm" variant="soft" color={statusTone(item.status)}>
            <Chip.Label>{t(`support.status.${item.status}`)}</Chip.Label>
          </Chip>
        </span>
        <span className="text-muted text-xs">{format.dateTime(item.created_at)}</span>
      </div>
      <bdi dir="auto" className="block text-sm whitespace-pre-line [overflow-wrap:anywhere]">
        {open ? item.body : short.text}
        {short.cut && !open ? "..." : ""}
      </bdi>
      {short.cut ? (
        <Button size="sm" variant="ghost" className="self-start" aria-expanded={open} onPress={() => setOpen((v) => !v)}>
          {t(open ? "support.less" : "support.showAll")}
        </Button>
      ) : null}
      {hasReply(item) ? (
        <section className="border-accent flex flex-col gap-1 border-s-2 ps-3" aria-label={t("support.reply")} data-testid={`support-reply-${item.id}`}>
          <span className="text-muted text-xs">{t("support.replied", {at: item.replied_at ? format.dateTime(item.replied_at) : ""})}</span>
          <bdi dir="auto" className="block text-sm whitespace-pre-line [overflow-wrap:anywhere]">
            {item.admin_reply}
          </bdi>
        </section>
      ) : null}
    </Card>
  );
}

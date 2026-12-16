"use client";

import {catalogKeys, useCatalogRequest, type Accepted, type ServiceCategory} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Chip, Skeleton} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState, type ReactNode} from "react";

import {Tech} from "../../data/Tech.tsx";
import {SectionEmpty} from "../../feedback/SectionEmpty.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {RefreshFailed} from "../shared/RefreshFailed.tsx";
import {keepRetry} from "../shared/restoreFocus.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {domainRefusedReason} from "./catalogParts.ts";

// p6-catalog 16.1. The parts the seven tabs have in common: a labelled fact, the card that holds a section, the loading, error and refresh-failed
// states of one query, the note that follows a request of the admin until the worker has done it, and the way a write reports its refusal.

export function Fact({label, children}: {label: string; children: ReactNode}) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="min-w-0 text-sm [overflow-wrap:anywhere]">{children}</dd>
    </div>
  );
}

/** One section of a tab: a heading, an optional line under it, optional actions at its end, then the content on a surface. */
export function Block({id, title, text, actions, children, testId}: {id: string; title: string; text?: string; actions?: ReactNode; children: ReactNode; testId?: string}) {
  return (
    <section aria-labelledby={`block-${id}`} className="flex flex-col gap-3" data-testid={testId}>
      <header className="flex flex-wrap items-end justify-between gap-3">
        <div className="flex min-w-0 flex-col gap-0.5">
          <h2 id={`block-${id}`} className="text-base font-medium">
            {title}
          </h2>
          {text ? <p className="text-muted text-sm">{text}</p> : null}
        </div>
        {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
      </header>
      {children}
    </section>
  );
}

export const surface = "bg-surface shadow-surface rounded-(--radius-box)";

/** `scrollLabel` makes the box a keyboard-focusable region: a table that scrolls sideways with nothing focusable inside would be out of reach of the keyboard (axe scrollable-region-focusable). */
export function Surface({children, className = "", testId, scrollLabel}: {children: ReactNode; className?: string; testId?: string; scrollLabel?: string}) {
  return (
    <div className={`${surface} ${className}`.trim()} data-testid={testId} {...(scrollLabel ? {role: "region", "aria-label": scrollLabel, tabIndex: 0} : {})}>
      {children}
    </div>
  );
}

export function EmptyBox({testId, title, text, icon = "inbox", action}: {testId?: string; title: string; text?: string; icon?: Parameters<typeof SectionEmpty>[0]["icon"]; action?: ReactNode}) {
  return (
    <Surface testId={testId}>
      <SectionEmpty icon={icon} title={title} description={text} size="md" className="py-10" action={action} />
    </Surface>
  );
}

export function Loading({label, rows = 3, height = "h-24"}: {label: string; rows?: number; height?: string}) {
  return (
    <div role="status" aria-busy="true" aria-label={label} className="flex flex-col gap-3">
      {Array.from({length: rows}, (_, i) => (
        <Skeleton key={i} className={`${height} w-full rounded-(--radius-box)`} />
      ))}
    </div>
  );
}

type QueryLike = {isPending: boolean; data: unknown; error: unknown; refetch: () => unknown; isFetchNextPageError?: boolean};

/**
 * The three states every list of the page shares, before any rows: loading, the section error with Retry, and the note that a refresh failed
 * while the last rows stay on screen. Returns what to draw above the content; the caller draws its own empty state and rows.
 */
export function QueryStates({query, loadingLabel, rows, height}: {query: QueryLike; loadingLabel: string; rows?: number; height?: string}) {
  return (
    <>
      {query.isPending ? <Loading label={loadingLabel} rows={rows} height={height} /> : null}
      <QueryErrors query={query} />
    </>
  );
}

/** The two error states of QueryStates without the skeleton, for a read that a tab makes beside its main one and that must not draw a second one. */
export function QueryErrors({query}: {query: QueryLike}) {
  return (
    <>
      {!query.data && !query.isPending ? <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} /> : null}
      {query.data && query.error && !query.isFetchNextPageError ? <RefreshFailed error={query.error} onRetry={() => query.refetch()} /> : null}
    </>
  );
}

export function StateChip({color, icon, label, testId}: {color: "success" | "danger" | "warning" | "default" | "accent"; icon?: "check" | "warning" | "error" | "info"; label: string; testId?: string}) {
  return (
    <Chip size="sm" variant="soft" color={color} data-testid={testId}>
      {icon ? <Icon name={icon} className="size-3.5" /> : null}
      <Chip.Label>{label}</Chip.Label>
    </Chip>
  );
}

/** The name of a category in the page's language, or its id when the list does not hold it (a stale row never reads blank). */
export function categoryName(categories: readonly ServiceCategory[] | undefined, id: string, locale: string): string {
  const c = categories?.find((x) => x.id === id);
  return c ? (locale === "fa" ? c.name_fa : c.name_en) : id;
}

/**
 * What the admin sees for a request they made. A write that answers 202 only queued work: the note follows its row every 2 s, says when the
 * worker is on it, when it is done (the lists are asked again then) and when it failed, with the reason in words when the page has them.
 */
export function RequestNote({id}: {id: string | null}) {
  const t = useTranslations("catalog");
  const query = useCatalogRequest(id);
  const queryClient = useQueryClient();
  const state = query.data?.state;
  const seen = useRef<string | null>(null);
  useEffect(() => {
    // Done is told once for each request: a later refetch of the same row must not ask every list again.
    if (id && (state === "done" || state === "failed") && seen.current !== `${id}:${state}`) {
      seen.current = `${id}:${state}`;
      void queryClient.invalidateQueries({queryKey: catalogKeys.all});
    }
  }, [id, state, queryClient]);
  if (!id) return null;
  // A failed read with no row to show is told, with Retry: a note that vanished would leave the admin with a toast and no way to learn what became of it.
  if (!query.data) return query.isPending ? null : <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} />;
  const row = query.data;
  const error = row.error ?? "";
  const known = error !== "" && t.has(`requestErrors.${error}` as never);
  const status = row.state === "failed" ? "danger" : row.state === "done" ? "success" : "accent";
  return (
    <Alert status={status} data-testid="catalog-request" data-state={row.state} role={row.state === "failed" ? "alert" : "status"}>
      <Alert.Indicator />
      <Alert.Content className="min-w-0">
        <Alert.Title>{t(`request.${row.state}.title`, {kind: t(`request.kinds.${row.kind}` as never)})}</Alert.Title>
        <Alert.Description>
          {row.state === "failed" ? (known ? t(`requestErrors.${error}` as never) : t("requestErrors.unknown")) : t(`request.${row.state}.text`)}
          {row.state === "failed" && error ? (
            <>
              {" "}
              <Tech className="text-xs">{error}</Tech>
            </>
          ) : null}
        </Alert.Description>
      </Alert.Content>
    </Alert>
  );
}

/** The id of the request the admin made last, and the note that follows it. A new one replaces the old: one note is enough. */
export function useTrackedRequest() {
  const [id, setId] = useState<string | null>(null);
  return {id, track: (accepted: Accepted | undefined) => setId(accepted?.request_id ?? null), note: <RequestNote id={id} />};
}

/**
 * One write with its own pending flag and refusal text, for a form that is not a confirm dialog. The write goes through the fresh-code wrapper and
 * is repeated once after the code. A refusal reads as the words of its code, and a `domain_refused` names its reason (15.1).
 */
export function useGuardedWrite() {
  const t = useTranslations("catalog");
  const errorText = useErrorText();
  const {send} = useCheckedWrite();
  const [error, setError] = useState<unknown>(null);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const message = (() => {
    if (error === null) return null;
    const reason = domainRefusedReason(error);
    if (reason) return `${errorText(error)} ${t(`domainRefused.${reason}`)}`;
    return errorText(error);
  })();
  async function run<T>(call: () => Promise<T>): Promise<{done: true; value: T} | {done: false}> {
    if (busy.current) return {done: false};
    busy.current = true;
    setPending(true);
    setError(null);
    try {
      return {done: true, value: await send(call)};
    } catch (failure) {
      // A session that ended or a fresh code that was refused is handled where the call is made; the rest reads in the form.
      if (!isHandledError(failure)) setError(failure);
      return {done: false};
    } finally {
      busy.current = false;
      setPending(false);
    }
  }
  return {run, pending, error, message, clear: () => setError(null)};
}

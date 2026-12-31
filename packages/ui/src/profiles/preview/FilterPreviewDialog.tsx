"use client";

import {hasCode, isApiError} from "@ctrlz/api-client/errors.ts";
import {useFolders} from "@ctrlz/api-client/hooks/rules.ts";
import {PREVIEW_WINDOWS, isPreviewFinished, usePreviewJob, useStartFilterPreview, type PreviewJob, type PreviewResult} from "@ctrlz/api-client/hooks/preview.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Alert, Button, Spinner} from "@heroui/react";
import {Segment} from "@heroui-pro/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {filterDialogValue, type FilterDialog} from "../../dialog/dialogValues.ts";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import type {UrlDialog} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {useScreenFieldText} from "../../feedback/useScreenFieldText.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {RuleDialog} from "../rules/RuleDialog.tsx";
import {setRuleDraftDomain} from "../rules/ruleDraft.ts";
import {PreviewChart} from "./PreviewChart.tsx";
import {PreviewList} from "./PreviewList.tsx";
import {isPartial, noChange, PREVIEW_NAME_LIMIT, windowAfterRefusal, windowsAfterRefusal} from "./previewModel.ts";
import {noteRefusedPreviewWindow, refusedPreviewWindow} from "./refusedWindow.ts";

// The preview dialog (spec p5-analytics 9.2, T-151 to T-153), `?filterDialog=preview:<filter>:<mode>[:<job>]`, opened from the mode menu of a profile that
// has an Endpoint at the Full level (previewModel `previewAccess`).
//
//   idle      what a preview is, the period, Run preview; or Apply without preview, the way out of a log nobody wants to wait for
//   running   the job is queued or running; polled every 2 s (api-client `usePreviewJob`)
//   result    the share, the numbers, the Partial Data badge, the chart and the list of the names whose answer changes, with Add rule and Apply
//   ended     failed, cancelled, stale or gone: what happened, and Run again
//
// A run is asked for by a press, not by opening the dialog: the day has 20 of them (p5 8.1) and a link, a reload or Back must not spend one. The job id joins
// the dialog's value once it exists, so a reload finds the same job. The preview reads the log and writes nothing, so it opens on a locked profile (P2 7.3);
// there Add rule and Apply are shut and say why, and the API would answer 423.

export type FilterPreviewDialogProps = {
  profileId: string;
  profileName: string;
  readOnly: boolean;
  dialog: Pick<UrlDialog, "open" | "close">;
  /** The value of the parameter, once the screen has checked the filter and the mode against the catalogue; `null` keeps the dialog shut. */
  parsed: FilterDialog | null;
  filterName: string;
  /** A mode's name in the page's language. */
  modeName: (mode: string) => string;
  /** The mode the profile has now, shown as the start of the change. */
  fromMode: string | undefined;
  /** The Filters screen's own write; true when it went through. */
  onApply: (mode: string) => Promise<boolean>;
};

export function FilterPreviewDialog(props: FilterPreviewDialogProps) {
  // One opening is one component: the period, the error and the rule dialog start fresh for each filter and mode.
  return props.parsed ? <PreviewBody key={`${props.parsed.filterId}:${props.parsed.mode}`} {...props} parsed={props.parsed} /> : null;
}

function PreviewBody({profileId, profileName, readOnly, dialog, parsed, filterName, modeName, fromMode, onApply}: FilterPreviewDialogProps & {parsed: FilterDialog}) {
  const t = useTranslations("profiles");
  const a = useTranslations("analytics");
  const c = useTranslations("common");
  const errorText = useErrorText();
  const fieldText = useScreenFieldText();
  const start = useStartFilterPreview();
  const job = usePreviewJob(profileId, parsed.filterId, parsed.jobId ?? undefined);
  const folders = useFolders(profileId);
  // The period the API refused as out of range (a tenant whose raw retention is 1 or 3 days): it and the longer ones leave the picker. It is read
  // from the session's memory of earlier openings (refusedWindow.ts), so a refusal is paid for once and not at every opening (C5-r2-3).
  const [refusedWindow, setRefusedWindow] = useState<number | null>(refusedPreviewWindow);
  const [windowDays, setWindowDays] = useState<number>(() => (refusedWindow === null ? 7 : windowAfterRefusal(PREVIEW_WINDOWS, refusedWindow)));
  const windows = windowsAfterRefusal(PREVIEW_WINDOWS, refusedWindow);
  const [startError, setStartError] = useState<unknown>(null);
  const [applying, setApplying] = useState(false);
  const [ruleFor, setRuleFor] = useState<string | null>(null);
  // The last result this opening saw. A rule added from a row, or the Apply of another tab, moves the profile's version and the server then answers
  // the same job as stale with no result: the list stays on screen under the banner, so a person can add a second rule from it.
  const [kept, setKept] = useState<{id: string; result: PreviewResult} | null>(null);
  const data: PreviewJob | undefined = job.data;
  if (data?.result && kept?.id !== data.id) setKept({id: data.id, result: data.result});

  const days = (n: number) => t("filters.preview.windowDays", {days: n});
  const run = async () => {
    setStartError(null);
    try {
      const jobId = await start.mutateAsync({profileId, filterId: parsed.filterId, targetMode: parsed.mode, windowDays});
      dialog.open(filterDialogValue({kind: "preview", filterId: parsed.filterId, mode: parsed.mode, jobId}));
    } catch (error) {
      if (hasCode(error, "validation_failed") && error.fields?.some((f) => f.name === "/window_days")) {
        noteRefusedPreviewWindow(windowDays);
        setRefusedWindow(refusedPreviewWindow());
        setWindowDays(windowAfterRefusal(PREVIEW_WINDOWS, windowDays));
      }
      setStartError(error);
    }
  };
  const apply = async () => {
    setApplying(true);
    const ok = await onApply(parsed.mode);
    setApplying(false);
    if (ok) dialog.close();
  };
  const addRule = (name: string) => {
    setRuleDraftDomain(name);
    setRuleFor(name);
  };

  // What the person is looking at.
  const asking = start.isPending || (parsed.jobId !== null && job.isPending);
  const gone = parsed.jobId !== null && job.isError && isApiError(job.error) && job.error.status === 404;
  const readFailed = parsed.jobId !== null && job.isError && !gone;
  const running = data !== undefined && !isPreviewFinished(data);
  const stale = data?.status === "done" && data.stale;
  const shown = data?.status === "done" && !data.stale ? data.result : stale && kept?.id === data?.id ? kept?.result : undefined;
  const ended = data !== undefined && (data.status === "failed" || data.status === "cancelled" || stale);
  const idle = parsed.jobId === null && !asking;

  const endText = (): string => {
    if (gone) return t("filters.preview.ends.gone");
    if (!data) return "";
    if (data.status === "cancelled") return t("filters.preview.ends.cancelled");
    if (stale) return t("filters.preview.ends.stale");
    if (data.error === "analytics_unavailable") return a("maintenance");
    if (data.error && t.has(`filters.preview.ends.${data.error}` as never)) return t(`filters.preview.ends.${data.error}` as never);
    return t("filters.preview.ends.internal");
  };
  const startText = (): string => {
    if (hasCode(startError, "preview_unavailable")) return a("preview_full_only");
    if (hasCode(startError, "validation_failed") && startError.fields?.length) return startError.fields.map((f) => fieldText(f.code)).join(" ");
    return errorText(startError);
  };

  // A fresh result is what Apply is for, so it leads; with none to lead (idle, ended, stale, gone) Run leads and Apply says it is without a preview.
  const fresh = shown !== undefined && !stale;
  const busy = asking || running;
  const footer = (
    <>
      {busy ? null : fresh ? (
        <>
          <PrimaryButton isDisabled={readOnly || applying} isPending={applying} onPress={() => void apply()}>
            {t("filters.preview.apply", {mode: modeName(parsed.mode)})}
          </PrimaryButton>
          <Button variant="secondary" onPress={() => void run()}>
            {t("filters.preview.runAgain")}
          </Button>
        </>
      ) : (
        <>
          <PrimaryButton onPress={() => void run()}>{idle ? t("filters.preview.run") : t("filters.preview.runAgain")}</PrimaryButton>
          <Button variant="secondary" isDisabled={readOnly || applying} isPending={applying} onPress={() => void apply()}>
            {t("filters.preview.applyDirect")}
          </Button>
        </>
      )}
      <Button variant="tertiary" onPress={dialog.close}>
        {c("close")}
      </Button>
    </>
  );

  return (
    <>
      <UrlModal
        dialog={{isOpen: ruleFor === null, close: dialog.close}}
        isLocked={applying}
        title={t("filters.preview.title", {name: filterName})}
        footer={footer}
        className="sm:max-w-[720px]"
      >
        <div className="flex flex-col gap-4" data-testid="filter-preview" data-state={shown ? "result" : running ? "running" : asking ? "starting" : ended || gone ? "ended" : "idle"}>
          <p className="text-sm font-medium">{t("filters.preview.change", {from: fromMode ? modeName(fromMode) : "", to: modeName(parsed.mode)})}</p>

          {readOnly ? (
            <Alert status="warning">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description>{t("filters.preview.locked")}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}

          {idle ? (
            <>
              <p className="text-muted text-sm">{t("filters.preview.intro", {to: modeName(parsed.mode)})}</p>
              <div className="flex flex-wrap items-center gap-3">
                <span id="preview-window-label" className="text-sm">
                  {t("filters.preview.window")}
                </span>
                <Segment aria-labelledby="preview-window-label" selectedKey={String(windowDays)} onSelectionChange={(key) => setWindowDays(Number(key))} size="sm">
                  {windows.map((d) => (
                    <Segment.Item key={d} id={String(d)}>
                      {days(d)}
                    </Segment.Item>
                  ))}
                </Segment>
              </div>
              {startError ? (
                <Alert status={hasCode(startError, "preview_unavailable") ? "warning" : "danger"}>
                  <Alert.Indicator />
                  <Alert.Content>
                    <Alert.Description role="alert">{startText()}</Alert.Description>
                  </Alert.Content>
                </Alert>
              ) : null}
            </>
          ) : null}

          {asking || running ? (
            <div role="status" className="flex items-center gap-3 py-6" data-testid="preview-running">
              <Spinner size="sm" />
              <p className="text-sm">{asking && !running ? t("filters.preview.starting") : t("filters.preview.running", {days: days(data?.window_days ?? windowDays)})}</p>
            </div>
          ) : null}

          {readFailed ? (
            <Alert status="danger">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description role="alert">{errorText(job.error)}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}

          {ended || gone ? (
            /* A catalogue too large for a preview is not a failure of the run: nothing went wrong and running it again changes nothing. */
            <Alert status={stale || data?.error === "catalog_too_large" ? "warning" : "danger"}>
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description role="alert">{endText()}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}
          {!idle && startError ? (
            <Alert status="danger">
              <Alert.Indicator />
              <Alert.Content>
                <Alert.Description role="alert">{startText()}</Alert.Description>
              </Alert.Content>
            </Alert>
          ) : null}

          {shown && data && !asking ? <Result result={shown} windowDays={data.window_days} canAdd={!readOnly} onAddRule={addRule} /> : null}
        </div>
      </UrlModal>
      <RuleDialog
        profileId={profileId}
        profileName={profileName}
        isOpen={ruleFor !== null}
        onClose={() => {
          setRuleFor(null);
          // The rule moved the profile's version: read the job again so the banner says so.
          void job.refetch();
        }}
        rule={null}
        folders={folders.data ?? []}
      />
    </>
  );
}

function Stat({label, value, hint}: {label: string; value: string; hint?: string}) {
  return (
    <div className="bg-surface-secondary flex min-w-0 flex-col gap-0.5 rounded-(--radius-box) p-3">
      <dt className="text-muted text-xs">{label}</dt>
      <dd className="text-lg font-medium tabular-nums">
        {value}
        {hint ? <span className="text-muted mt-0.5 block text-xs font-normal">{hint}</span> : null}
      </dd>
    </div>
  );
}

function Result({result, windowDays, canAdd, onAddRule}: {result: PreviewResult; windowDays: number; canAdd: boolean; onAddRule: (name: string) => void}) {
  const t = useTranslations("profiles");
  const a = useTranslations("analytics");
  const format = useAppFormat();
  const percent = (fraction: number) => format.number(fraction, {style: "percent", maximumFractionDigits: 1});
  const reasonWord = (r: string) => (t.has(`filters.preview.reasons.${r}` as never) ? t(`filters.preview.reasons.${r}` as never) : t("filters.preview.reasons.other"));
  return (
    <div className="flex flex-col gap-4">
      <header className="flex flex-col gap-0.5">
        <h3 className="text-base font-medium" data-testid="preview-headline">
          {t("filters.preview.headline", {count: result.changed})}
        </h3>
        {noChange(result) ? (
          <p className="text-muted text-sm">{t("filters.preview.none")}</p>
        ) : (
          <p className="text-muted text-sm">{t("filters.preview.headlineShare", {share: percent(result.share), days: t("filters.preview.windowDays", {days: windowDays})})}</p>
        )}
      </header>

      {isPartial(result) ? (
        <div data-testid="preview-partial">
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{a("partial", {reasons: format.list(result.reasons.map(reasonWord))})}</Alert.Title>
              <Alert.Description>{t("filters.preview.covered", {share: percent(result.covered_share)})}</Alert.Description>
            </Alert.Content>
          </Alert>
        </div>
      ) : null}

      <dl aria-label={t("filters.preview.stats.label")} className="grid grid-cols-2 gap-2 sm:grid-cols-4">
        <Stat label={t("filters.preview.stats.changed")} value={format.number(result.changed)} />
        <Stat label={t("filters.preview.stats.queries")} value={format.number(result.changed_queries)} />
        <Stat label={t("filters.preview.stats.share")} value={percent(result.share)} />
        <Stat label={t("filters.preview.stats.byRule")} value={format.number(result.decided_by_rule)} hint={t("filters.preview.stats.byRuleHint")} />
      </dl>
      {result.truncated ? <p className="text-muted text-xs">{t("filters.preview.truncated", {count: format.number(PREVIEW_NAME_LIMIT)})}</p> : null}
      {/* Which catalogue the answer is for (16.2): a release between two runs can change it, so a result carries its version. The answer has no date of it. */}
      <p className="text-muted text-xs" data-testid="preview-catalog">
        {t("filters.preview.catalogVersion", {n: format.number(result.catalog_version, {useGrouping: false})})}
      </p>

      {noChange(result) ? null : (
        <>
          <section aria-label={t("filters.preview.chart.title")} className="flex flex-col gap-1">
            <h4 className="text-sm font-medium">{t("filters.preview.chart.title")}</h4>
            <PreviewChart series={result.series} />
          </section>
          <PreviewList items={result.items} truncated={result.items_truncated} canAdd={canAdd} onAddRule={onAddRule} />
        </>
      )}
    </div>
  );
}

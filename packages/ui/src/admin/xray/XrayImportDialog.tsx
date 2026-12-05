"use client";

import {useCreateXrayConfigs, useParseXray, XRAY_CONFIGS_MAX, XRAY_PASTE_MAX, type XrayCandidate, type XrayConfigInput, type XrayConfigView, type XrayParseResult} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button, Card, Checkbox, Chip, Input, Label, TextField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import {useReportDirty} from "../../dialog/useReportDirty.ts";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {cleanMultiline, cleanName} from "../../forms/invisible.ts";
import {EditorActions} from "../../forms/EditorActions.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {IntegerField} from "../shared/IntegerField.tsx";
import {keepFocus} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {JsonField, LocationFields, UnknownKeys} from "./xrayFields.tsx";
import {
  batchConfigs,
  candidateFragment,
  candidateSavable,
  candidateStatus,
  emptyLocation,
  locationDraftError,
  locationKeyOf,
  pasteBodyBytes,
  PRIORITY_MAX,
  SAVE_BATCH_BYTES,
  suggestTag,
  validTag,
  type CandidateStatus,
  type LocationDraft,
} from "./xrayParts.ts";

// p4b-proxy 14.1, "Import": `?dialog=xrayImport`. A paste box; the candidates of `POST /xray-configs:parse` as rows, each with what was left
// out, its unknown keys (each with its own check box, D11) and the reasons for a refusal; a country and a tag for each; Save writes the chosen
// ones in requests of at most 64 exits and about 48 KiB (each request all or none, and the page says how many were saved when one is refused). The paste and the candidates hold credentials, so they live in the state of this dialog and are dropped when
// it closes. Parse and Save both need the fresh code, and the dialog asks for it as every admin write does.

export const XRAY_IMPORT_DIALOG = "xrayImport";

export function XrayImportDialog({node, configs}: {node: string; configs: readonly XrayConfigView[]}) {
  const t = useTranslations("nodes");
  const dialog = useUrlDialog("dialog");
  const open = dialog.value === XRAY_IMPORT_DIALOG;
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);
  return (
    <UrlModal dialog={dialog} isOpen={open} isLocked={busy} isDirty={dirty} title={t("xray.import.title")} className="sm:max-w-3xl">
      {open ? <ImportForm node={node} taken={configs} onClose={dialog.close} onBusy={setBusy} onDirty={setDirty} /> : null}
    </UrlModal>
  );
}

type Row = {include: boolean; location: LocationDraft; tag: string; priority: number | undefined; accepted: ReadonlySet<string>};

const STATUS_COLOR: Record<CandidateStatus, "success" | "warning" | "danger"> = {ok: "success", unknown: "warning", rejected: "danger"};

function initialRows(result: XrayParseResult, taken: ReadonlySet<string>): Row[] {
  const used = new Set(taken);
  return result.candidates.map((c) => {
    const tag = suggestTag(c.note, used);
    if (tag) used.add(tag);
    return {include: candidateStatus(c) !== "rejected", location: emptyLocation, tag, priority: 0, accepted: new Set<string>()};
  });
}

function ImportForm({taken, node, onClose, onBusy, onDirty}: {taken: readonly XrayConfigView[]; node: string; onClose: () => void; onBusy: (busy: boolean) => void; onDirty: (dirty: boolean) => void}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const errorText = useErrorText();
  const parse = useParseXray();
  const create = useCreateXrayConfigs();
  const {send} = useCheckedWrite();
  const form = useAdminForm({focus: "paste"});
  const [text, setText] = useState("");
  const [result, setResult] = useState<XrayParseResult | null>(null);
  const [rows, setRows] = useState<Row[]>([]);
  const [leftOut, setLeftOut] = useState(false);
  const [pending, setPending] = useState(false);
  const busy = useRef(false);
  const takenTags = new Set(taken.map((c) => c.tag));
  useReportDirty(text.trim() !== "", onDirty);

  const trimmed = cleanMultiline(text);
  // The route bounds the bytes of the request body, so the size is the encoded body and not the number of characters.
  const pasteBytes = pasteBodyBytes(node, trimmed);
  const tooLarge = pasteBytes > XRAY_PASTE_MAX;

  function patchRow(i: number, patch: Partial<Row>) {
    setRows((all) => all.map((r, k) => (k === i ? {...r, ...patch} : r)));
    form.clear();
  }

  function reset() {
    setResult(null);
    setRows([]);
    setLeftOut(false);
    form.clear();
  }

  async function read() {
    if (busy.current || form.blocked || trimmed === "" || tooLarge) return;
    busy.current = true;
    setPending(true);
    onBusy(true);
    form.clear();
    try {
      const got = await send(() => parse.mutateAsync({node, text: trimmed}));
      setResult(got);
      setRows(initialRows(got, takenTags));
      setLeftOut(false);
    } catch (error) {
      // `xray_too_large` is more than 100 links; a body above the bound is the pipeline's own `too_large` (the page counts bytes to avoid it).
      if (hasCode(error, "xray_too_large") || hasCode(error, "too_large")) form.fail(error, {field: "paste", message: errorText(error)});
      else form.fail(error);
    } finally {
      parse.reset();
      busy.current = false;
      setPending(false);
      onBusy(false);
    }
  }

  // What each row still lacks, so the Save button says how many are not complete and the row says what.
  const problems = (c: XrayCandidate, r: Row, i: number): string[] => {
    if (!r.include) return [];
    const out: string[] = [];
    if (!candidateSavable(c, r.accepted)) out.push("candidate");
    if (locationDraftError(r.location) !== undefined || (r.location.country.trim() === "" && cleanName(r.location.label) === "")) out.push("location");
    if (!validTag(r.tag) || takenTags.has(r.tag) || rows.some((o, k) => k !== i && o.include && o.tag === r.tag)) out.push("tag");
    if (r.priority === undefined) out.push("priority");
    return out;
  };
  const chosen = result ? result.candidates.map((c, i) => ({c, r: rows[i]!, i})).filter((x) => x.r?.include) : [];
  const incomplete = chosen.filter((x) => problems(x.c, x.r, x.i).length > 0).length;
  const needsLeftOut = (result?.left_out.length ?? 0) > 0 && !leftOut;
  // A node holds 64 exits in all, so what is chosen has to fit in the room the stored ones leave.
  const room = Math.max(0, XRAY_CONFIGS_MAX - taken.length);
  const overRoom = chosen.length > room;
  const canSave = chosen.length > 0 && incomplete === 0 && !needsLeftOut && !overRoom;

  async function save() {
    if (busy.current || form.blocked || !result) return;
    if (chosen.length === 0) return void toast.info(t("xray.import.nothing"));
    if (!canSave) return;
    busy.current = true;
    setPending(true);
    onBusy(true);
    form.clear();
    const body: XrayConfigInput[] = chosen.map(({c, r}) => ({
      location: locationKeyOf(r.location),
      tag: r.tag,
      priority: r.priority!,
      enabled: true,
      note: Array.from(c.note).slice(0, 200).join(""),
      fragment: candidateFragment(c),
      accept_unknown: [...r.accepted],
      accept_left_out: leftOut,
    }));
    let done = false;
    let saved = 0;
    try {
      // Each request is all or none. A longer list than one request takes goes in several, in order, and a refusal stops the rest.
      for (const batch of batchConfigs(body, XRAY_CONFIGS_MAX, SAVE_BATCH_BYTES)) {
        await send(() => create.mutateAsync({node, configs: batch}));
        saved += batch.length;
      }
      done = true;
      toast.success(t("xray.import.saved", {count: format.number(body.length)}));
      onClose();
    } catch (error) {
      if (saved > 0) {
        // The first `saved` chosen rows are on the node. They leave the choice, so another press sends the rest and not the whole list again.
        const stored = new Set(chosen.slice(0, saved).map((x) => x.i));
        setRows((all) => all.map((r, k) => (stored.has(k) ? {...r, include: false} : r)));
        toast.warning(t("xray.import.partial", {saved: format.number(saved), left: format.number(body.length - saved)}));
      }
      form.fail(error);
    } finally {
      if (!done) {
        busy.current = false;
        setPending(false);
        onBusy(false);
      }
    }
  }

  return (
    <AuthForm form={form} onSubmit={() => void (result ? save() : read())}>
      <p className="text-muted text-sm">{t("xray.import.intro")}</p>
      {result === null ? (
        <>
          <JsonField
            name="paste"
            label={t("xray.import.paste")}
            description={t("xray.import.pasteCount", {count: format.number(pasteBytes), max: format.number(XRAY_PASTE_MAX)})}
            value={text}
            onChange={(value) => {
              setText(value);
              form.clearField("paste");
            }}
            error={tooLarge ? t("xray.import.tooLarge", {max: format.number(XRAY_PASTE_MAX)}) : form.fieldMessage("paste")}
            isDisabled={pending}
            rows={10}
            testId="xray-import-paste"
            plain
          />
          <FormError error={form.formError} onRetry={() => keepFocus(() => read())} />
          <OfflineNotice />
          <EditorActions submitLabel={t("xray.import.read")} isPending={pending} isDisabled={trimmed === "" || tooLarge} retryIn={form.retryIn} onCancel={onClose} />
        </>
      ) : (
        <>
          <div className="flex flex-wrap items-center justify-between gap-2" data-testid="xray-import-summary">
            <span className="text-sm">
              {t("xray.import.found", {count: format.number(result.candidates.length)})} · {t("xray.import.release", {release: result.release})}
            </span>
            <Button size="sm" variant="tertiary" isDisabled={pending} onPress={reset}>
              {t("xray.import.clear")}
            </Button>
          </div>
          {result.errors.length > 0 ? (
            <div className="border-border flex flex-col gap-1 rounded-(--radius-box) border p-3" data-testid="xray-import-errors">
              <p className="text-sm font-medium">{t("xray.import.errors")}</p>
              {result.errors.map((e, i) => (
                <p key={`${e.line}-${i}`} className="text-muted text-xs">
                  {t("xray.import.errorLine", {line: format.number(e.line), msg: e.msg})}
                </p>
              ))}
            </div>
          ) : null}
          {result.left_out.length > 0 ? (
            <div className="flex flex-col gap-2">
              <p className="text-sm">{t("xray.import.leftOut", {list: result.left_out.join(", ")})}</p>
              <Checkbox name="accept_left_out" isSelected={leftOut} isDisabled={pending} onChange={setLeftOut}>
                <Checkbox.Content>
                  <Checkbox.Control>
                    <Checkbox.Indicator />
                  </Checkbox.Control>
                  {t("xray.import.acceptLeftOut")}
                </Checkbox.Content>
              </Checkbox>
            </div>
          ) : null}
          {result.candidates.length === 0 ? <p className="text-muted text-sm">{t("xray.import.none")}</p> : null}
          <div className="flex flex-col gap-3">
            {result.candidates.map((c, i) => {
              const r = rows[i];
              if (!r) return null;
              return <CandidateRow key={`${c.line}-${i}`} index={i} c={c} row={r} problems={problems(c, r, i)} pending={pending} onChange={(patch) => patchRow(i, patch)} />;
            })}
          </div>
          <FormError error={form.formError} onRetry={() => keepFocus(() => save())} />
          <OfflineNotice />
          {incomplete > 0 ? <p className="text-muted text-sm">{t("xray.import.left", {count: format.number(incomplete)})}</p> : null}
          {overRoom ? (
            <p role="alert" className="text-sm text-(--danger-text)" data-testid="xray-import-over-room">
              {t("xray.import.overRoom", {count: format.number(chosen.length), room: format.number(room)})}
            </p>
          ) : null}
          <EditorActions
            submitLabel={t("xray.import.save", {count: format.number(chosen.length)})}
            isPending={pending}
            isDisabled={!canSave}
            retryIn={form.retryIn}
            onCancel={onClose}
          />
        </>
      )}
    </AuthForm>
  );
}

function CandidateRow({
  index,
  c,
  row,
  problems,
  pending,
  onChange,
}: {
  index: number;
  c: XrayCandidate;
  row: Row;
  problems: string[];
  pending: boolean;
  onChange: (patch: Partial<Row>) => void;
}) {
  const t = useTranslations("nodes");
  const format = useAppFormat();
  const status = candidateStatus(c);
  const refused = status === "rejected";
  const text = candidateFragment(c);
  return (
    <Card className="gap-3 p-4" data-testid={`xray-candidate-${index}`} data-status={status}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Checkbox name={`include-${index}`} isSelected={row.include && !refused} isDisabled={pending || refused} onChange={(include) => onChange({include})}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            <span className="flex min-w-0 flex-col">
              <span className="text-sm font-medium">{c.note || t("xray.import.candidate.include")}</span>
              <span className="text-muted text-xs">
                <Tech>{c.protocol}</Tech> · {c.line > 0 ? t("xray.import.candidate.line", {line: format.number(c.line)}) : t("xray.import.candidate.json")}
              </span>
            </span>
          </Checkbox.Content>
        </Checkbox>
        <Chip size="sm" variant="soft" color={STATUS_COLOR[status]}>
          <Chip.Label>{t(`xray.import.candidate.status.${status}`)}</Chip.Label>
        </Chip>
      </div>
      {refused ? (
        <div className="flex flex-col gap-1" data-testid={`xray-candidate-${index}-rejected`}>
          <p className="text-sm font-medium">{t("xray.import.candidate.rejectedTitle")}</p>
          {c.rejected.map((x) => (
            <p key={`${x.path}-${x.msg}`} className="text-xs">
              <Tech className="[overflow-wrap:anywhere]">{x.path || "-"}</Tech> <span lang="en" dir="ltr">{x.msg}</span>
            </p>
          ))}
        </div>
      ) : (
        <>
          <UnknownKeys warnings={c.warnings} accepted={row.accepted} isDisabled={pending || !row.include} onToggle={(path, on) => {
            const next = new Set(row.accepted);
            if (on) next.add(path);
            else next.delete(path);
            onChange({accepted: next});
          }} />
          {row.include ? (
            <>
              <LocationFields value={row.location} onChange={(location) => onChange({location})} isDisabled={pending} compact idPrefix={`candidate-${index}`} />
              <div className="grid gap-3 sm:grid-cols-2">
                <TextField name={`tag-${index}`} variant="secondary" fullWidth autoComplete="off" isDisabled={pending} isInvalid={problems.includes("tag") && row.tag !== ""} value={row.tag} onChange={(tag) => onChange({tag: tag.toLowerCase()})}>
                  <Label>{t("xray.import.candidate.tag")}</Label>
                  <Input dir="ltr" maxLength={32} className="text-start" />
                </TextField>
                <IntegerField
                  name={`priority-${index}`}
                  label={t("xray.import.candidate.priority")}
                  value={row.priority}
                  onChange={(priority) => onChange({priority})}
                  min={0}
                  max={PRIORITY_MAX}
                  isDisabled={pending}
                  invalidMessage={t("xray.editor.priorityInvalid")}
                />
              </div>
            </>
          ) : null}
        </>
      )}
      {c.omitted.length > 0 || c.diff.length > 0 ? (
        <details className="text-sm" data-testid={`xray-candidate-${index}-diff`}>
          <summary className="cursor-pointer">{t("xray.import.candidate.diff", {count: format.number(c.diff.length + c.omitted.length)})}</summary>
          <ul className="mt-2 flex flex-col gap-1 text-xs">
            {c.omitted.map((o) => (
              <li key={o}>
                {t("xray.import.candidate.omitted")}: <Tech>{o}</Tech>
              </li>
            ))}
            {c.diff.map((d) => (
              <li key={`${d.path}-${d.msg}`}>
                <Tech className="[overflow-wrap:anywhere]">{d.path}</Tech> <span lang="en" dir="ltr">{d.msg}</span>
              </li>
            ))}
          </ul>
        </details>
      ) : null}
      {text !== "" ? (
        <details className="text-sm">
          <summary className="cursor-pointer">{t("xray.import.candidate.preview")}</summary>
          <pre dir="ltr" className="bg-default mt-2 max-h-64 overflow-auto rounded-(--radius-box) p-3 text-start font-mono text-xs" translate="no">
            {prettyJson(text)}
          </pre>
        </details>
      ) : null}
    </Card>
  );
}

function prettyJson(text: string): string {
  try {
    return JSON.stringify(JSON.parse(text), null, 2);
  } catch {
    return text;
  }
}

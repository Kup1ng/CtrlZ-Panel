"use client";

import {useCreateXrayConfigs, useLocations, useParseXray, useRevealXrayConfig, useUpdateXrayConfig, type XrayConfigView} from "@ctrlz/api-client/admin/hooks/xray.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {Alert, Button, Checkbox, Description, FieldError, Input, Label, Skeleton, Switch, TextField, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import {useReportDirty} from "../../dialog/useReportDirty.ts";
import {useUrlDialog, urlWithMany} from "../../dialog/useUrlDialog.ts";
import {useErrorText} from "../../feedback/errorText.ts";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {cleanMultiline, cleanName} from "../../forms/invisible.ts";
import {EditorActions} from "../../forms/EditorActions.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {IntegerField} from "../shared/IntegerField.tsx";
import {keepFocus} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {jsonErrorAt} from "./jsonError.ts";
import {JsonField, LocationFields, UnknownKeys} from "./xrayFields.tsx";
import {draftOfLocation, emptyLocation, locationDraftError, locationKeyOf, NOTE_MAX, PRIORITY_MAX, removalImpact, takenNotices, validTag, type LocationDraft} from "./xrayParts.ts";

// p4b-proxy 14.1, "Editor": `?dialog=xrayConfig` makes a new exit and `?dialog=xrayConfig&configId=<id>` edits one. An edit opens through
// `:reveal`, which asks for a fresh code first: no list holds a fragment, and this is the one place a fragment is read back. The fragment is
// the credential of an exit, so it lives in the state of this form and goes nowhere but the one request that saves it; it is sent only when
// the text changed, as the PUT says. A key the allow-list does not know is accepted by its path, each one, as in the import.

export const XRAY_CONFIG_DIALOG = "xrayConfig";

export function XrayConfigDialog({node, configs}: {node: string; configs: readonly XrayConfigView[]}) {
  const t = useTranslations("nodes");
  const dialog = useUrlDialog("dialog");
  const idParam = useUrlDialog("configId");
  const open = dialog.value === XRAY_CONFIG_DIALOG;
  const existing = idParam.value ? configs.find((c) => c.id === idParam.value) : undefined;
  const [busy, setBusy] = useState(false);
  const [dirty, setDirty] = useState(false);

  // Leaving takes both parameters out of the address, without a second history entry when the tab did not push them.
  const close = () => {
    dialog.close();
    if (new URL(window.location.href).searchParams.has("configId")) window.history.replaceState(null, "", urlWithMany(window.location.href, {configId: null}));
  };

  // A direct link to an exit that is not on this node (or is gone) opens nothing: the form would edit a row it cannot name.
  const editing = idParam.value !== null;
  const known = !editing || existing !== undefined;

  return (
    <UrlModal
      dialog={{isOpen: open, close}}
      isOpen={open && known}
      isLocked={busy}
      isDirty={dirty}
      title={existing ? t("xray.editor.titleEdit", {tag: existing.tag}) : t("xray.editor.titleNew")}
      className="sm:max-w-3xl"
    >
      {open && known ? <EditorForm key={existing?.id ?? "new"} node={node} existing={existing} taken={configs} onClose={close} onBusy={setBusy} onDirty={setDirty} /> : null}
    </UrlModal>
  );
}

type Draft = {tag: string; priority: number | undefined; enabled: boolean; note: string; location: LocationDraft};

function EditorForm({
  node,
  existing,
  taken,
  onClose,
  onBusy,
  onDirty,
}: {
  node: string;
  existing: XrayConfigView | undefined;
  taken: readonly XrayConfigView[];
  onClose: () => void;
  onBusy: (busy: boolean) => void;
  onDirty: (dirty: boolean) => void;
}) {
  const t = useTranslations("nodes");
  const c = useTranslations("common");
  const errorText = useErrorText();
  const reveal = useRevealXrayConfig();
  const create = useCreateXrayConfigs();
  const update = useUpdateXrayConfig();
  const parse = useParseXray();
  const {send} = useCheckedWrite();
  const form = useAdminForm({focus: "tag"});
  const [draft, setDraft] = useState<Draft>({
    tag: existing?.tag ?? "",
    priority: existing?.priority ?? 0,
    enabled: existing?.enabled ?? true,
    note: existing?.note ?? "",
    location: existing ? draftOfLocation(existing.location) : emptyLocation,
  });
  // The JSON as read back, and as it is now. An edit that never loaded it has nothing to send.
  const [original, setOriginal] = useState<string | null>(existing ? null : "");
  const [text, setText] = useState("");
  const [loadError, setLoadError] = useState<unknown>(null);
  const [warnings, setWarnings] = useState<{path: string; msg: string}[]>([]);
  const [accepted, setAccepted] = useState<ReadonlySet<string>>(new Set());
  const [leftOut, setLeftOut] = useState<"unasked" | "asked" | "accepted">("unasked");
  const [pending, setPending] = useState(false);
  // 13.1: an edit that takes the last exit of a location away (turned off, or moved elsewhere) from a pair that uses it, with the number of
  // profiles, or from the node's own resolver, says so and goes on with the second press of Save. What the answer says it took is shown after,
  // which is the only notice when the rows of `GET /locations` were not there to warn from.
  const locations = useLocations().data;
  const impact = existing ? removalImpact(locations, node, existing) : {empties: false, resolver: false, profiles: 0};
  const [warned, setWarned] = useState(false);
  const busy = useRef(false);
  const started = useRef(false);

  const id = existing?.id;
  const loading = existing !== undefined && original === null && loadError === null;

  async function load() {
    if (id === undefined) return;
    setLoadError(null);
    try {
      // The fresh-code dialog opens here when the window is closed, and the call is repeated once.
      const got = await send(() => reveal.mutateAsync(id));
      setOriginal(got.fragment);
      setText(got.fragment);
    } catch (error) {
      setLoadError(error);
    } finally {
      reveal.reset();
    }
  }

  useEffect(() => {
    if (started.current) return;
    started.current = true;
    void load();
    // The first render only: a Retry calls load itself.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const changed = original === null ? false : cleanMultiline(text) !== cleanMultiline(original);
  // The draft as the form opened, to tell an edit that holds something from one that was only opened. A pasted exit holds credentials and takes minutes to fill.
  const [opened] = useState(() => JSON.stringify(draft));
  useReportDirty(changed || JSON.stringify(draft) !== opened, onDirty);
  const sendsFragment = existing === undefined || changed;

  const movesAway = existing !== undefined && JSON.stringify(locationKeyOf(draft.location)).toLowerCase() !== JSON.stringify(locationKeyOf(draftOfLocation(existing.location))).toLowerCase();
  const leaves = (impact.empties || impact.resolver) && (!draft.enabled || movesAway);

  function edit(next: Partial<Draft>) {
    setDraft((d) => ({...d, ...next}));
    setWarned(false);
    form.clear();
  }

  async function submit() {
    if (busy.current || form.blocked || loading) return;
    form.clear();
    const tag = draft.tag.trim();
    if (!validTag(tag)) return form.setFieldError("tag", t("xray.editor.tagInvalid"));
    if (taken.some((c) => c.tag === tag && c.id !== id)) return form.setFieldError("tag", errorText({code: "tag_taken"}));
    if (draft.priority === undefined || draft.priority < 0 || draft.priority > PRIORITY_MAX) return form.setFieldError("priority", t("xray.editor.priorityInvalid"));
    if (locationDraftError(draft.location)) return form.setFieldError(draft.location.country.trim() === "" ? "label" : "country", t("xray.editor.locationInvalid"));
    if (sendsFragment) {
      if (cleanMultiline(text) === "") return form.setFieldError("fragment", t("xray.editor.fragmentRequired"));
      if (jsonErrorAt(cleanMultiline(text))) return; // the field shows the line and the column
    }
    if (leaves && !warned) return setWarned(true);
    busy.current = true;
    setPending(true);
    onBusy(true);
    const key = locationKeyOf(draft.location);
    const accept = [...accepted];
    try {
      let notices: ReturnType<typeof takenNotices> = [];
      if (existing) {
        const out = await send(() =>
          update.mutateAsync({
            id: existing.id,
            location: key,
            tag,
            priority: draft.priority!,
            enabled: draft.enabled,
            note: cleanName(draft.note),
            ...(changed ? {fragment: cleanMultiline(text), accept_unknown: accept, accept_left_out: leftOut === "accepted"} : {}),
          }),
        );
        notices = takenNotices(out);
      } else {
        await send(() =>
          create.mutateAsync({
            node,
            configs: [{location: key, tag, priority: draft.priority!, enabled: draft.enabled, note: cleanName(draft.note), fragment: cleanMultiline(text), accept_unknown: accept, accept_left_out: leftOut === "accepted"}],
          }),
        );
      }
      toast.success(t("xray.editor.saved"));
      for (const key of notices) toast.warning(t(`xray.locations.toast.${key}`));
      setPending(false);
      busy.current = false;
      onBusy(false);
      onClose();
      return;
    } catch (error) {
      if (hasCode(error, "xray_unknown_keys")) await showUnknown(error);
      else if (hasCode(error, "xray_left_out")) {
        setLeftOut("asked");
        form.fail(error, {field: "fragment", message: errorText(error)});
      } else if (hasCode(error, "xray_rejected")) form.fail(error, {field: "fragment", message: errorText(error)});
      else if (hasCode(error, "tag_taken")) form.fail(error, {field: "tag", message: errorText(error)});
      else if (hasCode(error, "location_invalid")) form.fail(error, {field: draft.location.country.trim() === "" ? "label" : "country", message: errorText(error)});
      else form.fail(error);
    }
    busy.current = false;
    setPending(false);
    onBusy(false);
  }

  // The paths of the unknown keys come from the same check the import runs; the answer holds a fragment, so it stays in this function.
  async function showUnknown(original: unknown) {
    try {
      const result = await send(() => parse.mutateAsync({node, text: cleanMultiline(text)}));
      const found = result.candidates.flatMap((c) => c.warnings);
      setWarnings(found);
      if (found.length === 0) form.fail(original);
    } catch (error) {
      form.fail(error);
    } finally {
      parse.reset();
    }
  }

  const allAccepted = warnings.every((w) => accepted.has(w.path));
  const submitDisabled = loading || (warnings.length > 0 && !allAccepted);

  return (
    <AuthForm form={form} onSubmit={() => void submit()}>
      {loading ? (
        <div role="status" aria-busy="true" className="flex flex-col gap-2" data-testid="xray-editor-loading">
          <span className="text-muted text-sm">{t("xray.editor.opening")}</span>
          <Skeleton className="h-40 w-full rounded-(--radius-box)" />
        </div>
      ) : null}
      {loadError !== null ? (
        <Alert status="danger" data-testid="xray-editor-open-failed">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Title>{t("xray.editor.openFailed")}</Alert.Title>
            <Alert.Description>{errorText(loadError)}</Alert.Description>
          </Alert.Content>
          <Button size="sm" variant="secondary" onPress={() => keepFocus(() => load())}>
            {c("retry")}
          </Button>
        </Alert>
      ) : null}
      <div className="grid gap-3 sm:grid-cols-2">
        <TextField name="tag" variant="secondary" fullWidth autoComplete="off" isDisabled={pending} isInvalid={form.fieldMessage("tag") !== undefined} value={draft.tag} onChange={(tag) => edit({tag: tag.toLowerCase()})}>
          <Label>{t("xray.editor.tag")}</Label>
          <Input dir="ltr" maxLength={32} className="text-start" />
          <Description>{t("xray.editor.tagHint")}</Description>
          <FieldError>{form.fieldMessage("tag")}</FieldError>
        </TextField>
        <IntegerField
          name="priority"
          label={t("xray.editor.priority")}
          description={t("xray.editor.priorityHint")}
          value={draft.priority}
          onChange={(priority) => edit({priority})}
          min={0}
          max={PRIORITY_MAX}
          isDisabled={pending}
          error={form.fieldMessage("priority")}
          invalidMessage={t("xray.editor.priorityInvalid")}
        />
      </div>
      <fieldset className="flex flex-col gap-2">
        <legend className="text-sm font-medium">{t("xray.editor.location")}</legend>
        <LocationFields value={draft.location} onChange={(location) => edit({location})} isDisabled={pending} idPrefix="editor" />
        {form.fieldMessage("country") ?? form.fieldMessage("label") ? (
          <p role="alert" className="text-sm text-(--danger-text)">
            {form.fieldMessage("country") ?? form.fieldMessage("label")}
          </p>
        ) : null}
      </fieldset>
      <TextField name="note" variant="secondary" fullWidth autoComplete="off" isDisabled={pending} value={draft.note} onChange={(note) => edit({note})}>
        <Label>{t("xray.editor.note")}</Label>
        <Input maxLength={NOTE_MAX} />
      </TextField>
      <Switch name="enabled" aria-label={t("xray.editor.on")} isSelected={draft.enabled} isDisabled={pending} onChange={(enabled) => edit({enabled})}>
        <Switch.Content>
          <Switch.Control>
            <Switch.Thumb />
          </Switch.Control>
          {t("xray.editor.on")}
        </Switch.Content>
      </Switch>
      {leaves ? (
        <Alert status="warning" data-testid="xray-removal-warning">
          <Alert.Indicator />
          <Alert.Content>
            <Alert.Title>{impact.empties ? t("xray.removal.editTitle") : t("xray.removal.resolverTitle")}</Alert.Title>
            <Alert.Description>
              {impact.empties ? <span className="block">{t("xray.removal.warning", {count: impact.profiles})}</span> : null}
              {impact.resolver ? (
                <span className="block" data-testid="xray-resolver-warning">
                  {t("xray.removal.resolver")}
                </span>
              ) : null}
              {warned ? <span className="block">{t("xray.removal.again")}</span> : null}
            </Alert.Description>
          </Alert.Content>
        </Alert>
      ) : null}
      {!loading && loadError === null ? (
        <>
          <JsonField
            name="fragment"
            label={t("xray.editor.fragment")}
            description={`${t("xray.editor.fragmentHint")}${existing && !changed ? ` ${t("xray.editor.unchanged")}` : ""}`}
            value={text}
            onChange={(value) => {
              setText(value);
              setWarnings([]);
              setAccepted(new Set());
              form.clearField("fragment");
            }}
            error={form.fieldMessage("fragment")}
            isDisabled={pending}
            testId="xray-editor-json"
          />
          <p className="text-muted -mt-2 text-xs">
            <Tech>{'{"outbounds": [ ... ]}'}</Tech>
          </p>
        </>
      ) : null}
      {warnings.length > 0 ? (
        <>
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{t("xray.unknown.title")}</Alert.Title>
              <Alert.Description>{t("xray.unknown.text")}</Alert.Description>
            </Alert.Content>
          </Alert>
          <UnknownKeys
            warnings={warnings}
            accepted={accepted}
            isDisabled={pending}
            onToggle={(path, on) =>
              setAccepted((prev) => {
                const next = new Set(prev);
                if (on) next.add(path);
                else next.delete(path);
                return next;
              })
            }
          />
        </>
      ) : null}
      {leftOut === "asked" || leftOut === "accepted" ? (
        <Checkbox name="accept_left_out" isSelected={leftOut === "accepted"} isDisabled={pending} onChange={(on) => setLeftOut(on ? "accepted" : "asked")}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            {t("xray.import.acceptLeftOut")}
          </Checkbox.Content>
        </Checkbox>
      ) : null}
      <FormError error={form.formError} onRetry={() => keepFocus(() => submit())} />
      <OfflineNotice />
      <EditorActions submitLabel={t("xray.editor.save")} isPending={pending} isDisabled={submitDisabled} retryIn={form.retryIn} onCancel={onClose} cancelLabel={t("xray.editor.close")} />
    </AuthForm>
  );
}

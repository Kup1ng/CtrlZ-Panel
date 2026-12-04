"use client";

import type {NodeView} from "@ctrlz/api-client/admin/hooks/nodes.ts";
import {nodeResolverQueryOptions, useNodeResolver, usePutNodeResolver, type NodeResolver} from "@ctrlz/api-client/admin/hooks/resolver.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button, Skeleton, toast} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {SectionError} from "../../feedback/SectionError.tsx";
import {isHandledError} from "../../feedback/handleApiError.ts";
import {AuthForm} from "../../forms/AuthForm.tsx";
import {FormError, OfflineNotice} from "../../forms/FormError.tsx";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {NodeCard} from "../nodes/NodeCard.tsx";
import {keepFocus, keepRetry} from "../shared/restoreFocus.ts";
import {useAdminForm} from "../shared/useAdminForm.ts";
import {useCheckedWrite} from "../shared/useCheckedWrite.ts";
import {ResolveGroups} from "./ResolveGroups.tsx";
import {ResolveModeField} from "./ResolveMode.tsx";
import {ResolveRules} from "./ResolveRules.tsx";
import {canon, checkDraft, draftOf, isDirty, requestOf, requestOfDoc, type Draft, type DraftProblem} from "./resolveParts.ts";

// p4b-proxy 8.2, `?tab=resolve`: the mode, the groups with their upstreams in order, the rules in order, and the health each upstream's node
// reported. The save asks the fresh code (`PUT /nodes/{id}/resolver` is `admin-fresh`) and, before it sends, reads the document again: when another
// admin saved in the meantime nothing is sent and the draft says so, so a save never overwrites what the admin did not see.

export function NodeResolveTab({node}: {node: NodeView}) {
  const t = useTranslations("nodes");
  const query = useNodeResolver(node.id);
  if (query.isPending) {
    return (
      <div role="status" aria-busy="true" aria-label={t("node.resolve.loading")} className="flex flex-col gap-4">
        <Skeleton className="h-40 w-full rounded-(--radius-box)" />
        <Skeleton className="h-64 w-full rounded-(--radius-box)" />
      </div>
    );
  }
  if (!query.data) return <SectionError error={query.error} onRetry={keepRetry(() => query.refetch())} />;
  return <ResolveEditor key={node.id} node={node} doc={query.data} stale={query.isError} />;
}

/** The health of each stored upstream, taken from the document the page last read, onto the rows of the draft. */
function withHealth(draft: Draft, doc: NodeResolver): Draft {
  const health = new Map(doc.groups.flatMap((g) => g.upstreams.map((u) => [u.id, u.health] as const)));
  return {...draft, groups: draft.groups.map((g) => ({...g, upstreams: g.upstreams.map((u) => ({...u, health: u.id ? health.get(u.id) : undefined}))}))};
}

function ResolveEditor({node, doc, stale}: {node: NodeView; doc: NodeResolver; stale: boolean}) {
  const t = useTranslations("nodes");
  const a = useTranslations("admin");
  const e = useTranslations("errors");
  const format = useAppFormat();
  const save = usePutNodeResolver();
  const {write, pending} = useCheckedWrite();
  const form = useAdminForm();
  const busy = useRef(false);
  // `base` is the document the draft was made from. A document that differs from it in anything but health is another admin's save.
  const [base, setBase] = useState(doc);
  const [draft, setDraft] = useState<Draft>(() => draftOf(doc));
  const revoked = node.status === "revoked";
  const dirty = isDirty(draft, base);
  const moved = canon(requestOfDoc(doc)) !== canon(requestOfDoc(base));
  // Nothing typed yet and the server moved: follow it. Something typed: say so and let the admin choose.
  if (moved && !dirty) {
    setBase(doc);
    setDraft(draftOf(doc));
  }
  const conflict = moved && dirty;
  const shown = withHealth(draft, doc);
  const active = {groups: draft.mode !== "recursive", rules: draft.mode === "hybrid"};
  const edit = (next: Draft) => {
    setDraft(next);
    form.clear();
  };
  // The sentences are the ones the route's own refusals use (errors.fields and admin.fieldErrors), so a mistake the page finds first reads as the route would say it.
  const problemText = (code: DraftProblem["code"]): string => {
    switch (code) {
      case "required":
        return e("fields.required");
      case "invalid":
        return e("fields.invalid");
      case "duplicate":
        return e("fields.duplicate");
      case "exceeded":
        return e("fields.exceeded");
      case "empty":
        return a("fieldErrors.empty");
      case "out_of_range":
        return a("fieldErrors.out_of_range");
      case "unknown":
        return a("fieldErrors.unknown");
      case "needs_upstream":
        return a("fieldErrors.needs_upstream");
      case "not_last":
        return a("fieldErrors.not_last");
    }
  };

  async function submit() {
    if (busy.current || form.blocked || !dirty || conflict || revoked) return;
    const problem = checkDraft(draft);
    if (problem) return form.setFieldError(problem.field, problemText(problem.code));
    busy.current = true;
    form.clear();
    let saved: NodeResolver | undefined;
    try {
      const written = await write({options: nodeResolverQueryOptions(node.id), pick: (d: NodeResolver) => canon(requestOfDoc(d)), seen: canon(requestOfDoc(base)), same: (x, y) => x === y}, async () => {
        saved = await save.mutateAsync({id: node.id, ...requestOf(draft)});
      });
      if (!written || !saved) return;
      setBase(saved);
      setDraft(draftOf(saved));
      toast.success(t("node.resolve.saved"));
    } catch (error) {
      // The route names the field (resolver_invalid, upstream_loop, via_location_*): it is shown where the input is, or as the form's own error when the page has no such input.
      if (!isHandledError(error)) form.fail(error);
    } finally {
      busy.current = false;
    }
  }

  return (
    <div className="flex flex-col gap-6" data-testid="node-resolve" data-node-mode={node.resolve_mode}>
      <NodeCard title={t("node.resolve.title")} description={t("node.resolve.text")} testId="resolve-card">
        {revoked ? <p className="text-muted text-sm">{t("node.resolve.revoked")}</p> : null}
        {doc.reported_at ? (
          <p className="text-muted text-xs" data-testid="resolve-reported">
            {stale ? t("node.resolve.staleRead") : null} {t("node.resolve.reportedAt", {when: format.relative(doc.reported_at)})}
          </p>
        ) : (
          <p className="text-muted text-xs" data-testid="resolve-not-reported">
            {t("node.resolve.notReported")}
          </p>
        )}
        <AuthForm form={form} onSubmit={() => void submit()}>
          <ResolveModeField value={draft.mode} isDisabled={pending || revoked} onChange={(mode) => edit({...draft, mode})} />
          <ResolveGroups draft={shown} edit={edit} locations={doc.available_locations} form={form} isDisabled={pending || revoked} active={active.groups} />
          <ResolveRules draft={draft} edit={edit} form={form} isDisabled={pending || revoked} active={active.rules} />
          {conflict ? (
            <div className="border-warning flex flex-wrap items-center justify-between gap-3 rounded-(--radius-box) border p-3 text-sm" role="status" data-testid="resolve-conflict">
              <span>{t("node.resolve.conflict")}</span>
              <Button
                size="sm"
                variant="secondary"
                onPress={() => {
                  setBase(doc);
                  setDraft(draftOf(doc));
                  form.clear();
                }}
              >
                {t("node.resolve.useServer")}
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
                setDraft(draftOf(base));
              }}
            >
              {a("settings.cancel")}
            </Button>
            <PrimaryButton type="submit" isPending={pending} isDisabled={!dirty || conflict || revoked || form.retryIn > 0}>
              {form.retryIn > 0 ? a("settings.retryIn", {seconds: form.retryIn}) : t("node.resolve.submit")}
            </PrimaryButton>
          </div>
        </AuthForm>
      </NodeCard>
    </div>
  );
}

"use client";

import {useEndpoints} from "@ctrlz/api-client/hooks/endpoints.ts";
import {useResolverView, type ResolverView} from "@ctrlz/api-client/hooks/setup.ts";
import {FieldSelect} from "@ctrlz/ui/admin/shared/FieldSelect.tsx";
import {TechCopyRow} from "@ctrlz/ui/data/TechCopyRow.tsx";
import {SecretCopyNote} from "@ctrlz/ui/setup/SecretCopyNote.tsx";
import {SECRET_VALUES, VALUE_KEYS, valueOf, type ValueKey} from "@ctrlz/ui/setup/guide.ts";
import {useTranslations} from "next-intl";
import {createContext, useContext, useState, type ReactNode} from "react";

// `Values` and the value rows of `SetupSteps` (p7 11.3). The page is the same for everyone; the person's own values come from
// `GET /endpoints/{id}/resolvers` in their browser, for the Endpoint they choose. With none chosen, or none ready, every value is a
// placeholder, so the page never shows an address that is not theirs. One choice serves every element of the page.

const Scope = createContext<{endpointId: string | null; choose: (id: string | null) => void} | null>(null);

export function ValuesScope({children}: {children: ReactNode}) {
  const [endpointId, choose] = useState<string | null>(null);
  return <Scope value={{endpointId, choose}}>{children}</Scope>;
}

type Source = {view: ResolverView | undefined; note: "choose" | "none" | "loading" | "failed" | "notReady" | null};

/** The Resolver view of the chosen Endpoint, and what to say when there is none. */
export function useDocsView(): Source {
  const scope = useContext(Scope);
  const endpointId = scope?.endpointId ?? null;
  const endpoints = useEndpoints();
  const query = useResolverView(endpointId ?? undefined);
  if (endpointId === null) {
    if (endpoints.isPending) return {view: undefined, note: "loading"};
    // A list that failed to load is not an empty one: a 429 or a 5xx must not tell a person with Endpoints that they have none.
    if (endpoints.isError && endpoints.endpoints.length === 0) return {view: undefined, note: "failed"};
    return {view: undefined, note: endpoints.endpoints.length === 0 ? "none" : "choose"};
  }
  if (query.isPending) return {view: undefined, note: "loading"};
  if (query.isError) return {view: undefined, note: "failed"};
  return query.data.ready ? {view: query.data, note: null} : {view: undefined, note: "notReady"};
}

export function EndpointPicker() {
  const t = useTranslations("docs");
  const scope = useContext(Scope);
  const {endpoints} = useEndpoints();
  if (!scope || endpoints.length === 0) return null;
  return (
    <div className="max-w-sm">
      <FieldSelect
        label={t("values.endpoint")}
        placeholder={t("values.choose")}
        options={endpoints.map((e) => ({id: e.id, label: e.name, textValue: e.name}))}
        value={scope.endpointId}
        onChange={(id) => scope.choose(id)}
      />
    </div>
  );
}

/** One value: the person's own with a Copy button, or a placeholder that cannot be copied. */
export function ValueRow({name, view}: {name: ValueKey; view: ResolverView | undefined}) {
  const t = useTranslations("docs");
  const s = useTranslations("setup");
  const value = view ? valueOf(view, name) : undefined;
  const label = s(`wizard.values.${name}`);
  if (value) return <TechCopyRow label={label} value={value} secret={SECRET_VALUES.includes(name)} />;
  return (
    <div className="flex min-w-0 flex-wrap items-center gap-2 text-sm" data-docs-placeholder={name}>
      <span className="text-muted text-xs">{label}</span>
      <span className="bg-default text-muted rounded-(--radius-box) px-2 py-1 italic">{t(`values.placeholder.${name}`)}</span>
    </div>
  );
}

export function Values({keys}: {keys: string}) {
  const t = useTranslations("docs");
  const {view, note} = useDocsView();
  const names = keys.split(/\s+/).filter((k): k is ValueKey => (VALUE_KEYS as readonly string[]).includes(k));
  return (
    <section aria-label={t("values.title")} data-docs-values className="bg-surface my-4 flex flex-col gap-3 rounded-(--radius-box) p-4">
      <h4 className="text-sm font-medium">{t("values.title")}</h4>
      <EndpointPicker />
      {note ? <p className="text-muted text-xs">{t(`values.${note}`)}</p> : null}
      {names.map((name) => (
        <ValueRow key={name} name={name} view={view} />
      ))}
      {view && names.some((n) => SECRET_VALUES.includes(n)) ? <SecretCopyNote /> : null}
    </section>
  );
}

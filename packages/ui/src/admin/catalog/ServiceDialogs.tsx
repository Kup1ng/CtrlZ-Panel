"use client";

import {useCatalogService, useCreateService, useEditServiceDomains, usePatchService, type ServiceCategory, type ServiceDetail, type ServiceDomain, type ServicePatch} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {ServiceLogo} from "@ctrlz/icons/ServiceLogo.tsx";
import {Button, Checkbox, Description, FieldError, Input, Label, TextArea, TextField, toast} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {UrlModal} from "../../dialog/UrlModal.tsx";
import type {UrlDialog} from "../../dialog/useUrlDialog.ts";
import {cleanProse, stripInvisible} from "../../forms/invisible.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {FieldSelect} from "../shared/FieldSelect.tsx";
import {BlockSkeleton} from "../shared/BlockSkeleton.tsx";
import {buildServiceCreate, cleanPattern, emptyDraft, isBlankName, isLongName, NAME_MAX, parseRegions, serviceOfDialog, type DraftError, type ServiceDraft} from "./catalogParts.ts";
import {categoryName, Fact, StateChip, useGuardedWrite} from "./CatalogChrome.tsx";

// p6-catalog 15.1 and 16.1, tab "Services": the panel of one service (`?dialog=service.<slug>`) and the form that adds one (`?dialog=addService`).
// Names, regions, risk, domains by origin and by check, the logo or its letter; Add, Edit, Deprecate. Every write is `admin-fresh` and goes through
// `useGuardedWrite`. The page checks what it can before the call (the slug, a Persian letter in the Persian name, one to fourteen domains); a taken
// slug, a refused domain, an Iranian name and an unknown logo are the route's answers and are shown in words, never guessed here.

const ADD = "addService";

export function ServiceDialogs({dialog, categories}: {dialog: UrlDialog; categories: ServiceCategory[]}) {
  const t = useTranslations("catalog");
  const slug = serviceOfDialog(dialog.value);
  const adding = dialog.value === ADD;
  return (
    <>
      <UrlModal dialog={dialog} isOpen={slug !== null} title={t("services.panel.title")} className="sm:max-w-[640px]">
        {slug !== null ? <Panel slug={slug} categories={categories} onClose={dialog.close} /> : null}
      </UrlModal>
      <UrlModal dialog={dialog} isOpen={adding} title={t("services.add.title")} className="sm:max-w-[560px]">
        {adding ? <AddForm categories={categories} onClose={dialog.close} /> : null}
      </UrlModal>
    </>
  );
}

export const ADD_SERVICE_DIALOG = ADD;

function useCategoryOptions(categories: ServiceCategory[]) {
  const locale = useLocale();
  return categories.map((c) => ({id: c.id, label: categoryName(categories, c.id, locale), textValue: categoryName(categories, c.id, locale)}));
}

function AddForm({categories, onClose}: {categories: ServiceCategory[]; onClose: () => void}) {
  const t = useTranslations("catalog");
  const c = useTranslations("common");
  const create = useCreateService();
  const write = useGuardedWrite();
  const [draft, setDraft] = useState<ServiceDraft>(emptyDraft());
  const [errors, setErrors] = useState<Partial<Record<keyof ServiceDraft, DraftError>>>({});
  const options = useCategoryOptions(categories);
  const set = <K extends keyof ServiceDraft>(key: K, value: ServiceDraft[K]) => {
    setDraft((d) => ({...d, [key]: value}));
    setErrors((e) => ({...e, [key]: undefined}));
    write.clear();
  };
  const dirty = JSON.stringify(draft) !== JSON.stringify(emptyDraft());
  const message = (field: keyof ServiceDraft) => (errors[field] ? t(`services.errors.${errors[field]}` as never) : undefined);

  async function submit() {
    const built = buildServiceCreate(draft);
    if (!built.ok) return setErrors(built.errors);
    const done = await write.run(() => create.mutateAsync(built.body));
    if (done.done) {
      toast.success(t("services.add.created", {name: built.body.name_en}));
      onClose();
    }
  }

  return (
    <form
      className="flex flex-col gap-4"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
      data-testid="service-add"
      data-dirty={dirty}
    >
      <p className="text-muted text-sm">{t("services.add.text")}</p>
      <TextField name="slug" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={!!errors.slug} value={draft.slug} onChange={(v) => set("slug", v)}>
        <Label>{t("services.fields.slug")}</Label>
        <Input dir="ltr" maxLength={64} />
        <Description>{t("services.fields.slugHint")}</Description>
        <FieldError>{message("slug")}</FieldError>
      </TextField>
      <div className="grid gap-4 sm:grid-cols-2">
        <TextField name="name_en" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={!!errors.name_en} value={draft.name_en} onChange={(v) => set("name_en", v)}>
          <Label>{t("services.fields.nameEn")}</Label>
          <Input dir="ltr" maxLength={NAME_MAX} />
          <FieldError>{message("name_en")}</FieldError>
        </TextField>
        <TextField name="name_fa" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={!!errors.name_fa} value={draft.name_fa} onChange={(v) => set("name_fa", v)}>
          <Label>{t("services.fields.nameFa")}</Label>
          <Input dir="rtl" maxLength={NAME_MAX} />
          <FieldError>{message("name_fa")}</FieldError>
        </TextField>
      </div>
      <FieldSelect label={t("services.fields.category")} value={draft.category || null} onChange={(v) => set("category", v)} options={options} error={message("category")} isDisabled={write.pending} placeholder={t("services.fields.categoryPlaceholder")} />
      <TextField name="domains" variant="secondary" fullWidth isDisabled={write.pending} isInvalid={!!errors.domains} value={draft.domains} onChange={(v) => set("domains", v)}>
        <Label>{t("services.fields.domains")}</Label>
        <TextArea dir="ltr" rows={4} />
        <Description>{t("services.fields.domainsHint")}</Description>
        <FieldError>{message("domains")}</FieldError>
      </TextField>
      <TextField name="regions" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={!!errors.regions} value={draft.regions} onChange={(v) => set("regions", v)}>
        <Label>{t("services.fields.regions")}</Label>
        <Input dir="ltr" />
        <Description>{t("services.fields.regionsHint")}</Description>
        <FieldError>{message("regions")}</FieldError>
      </TextField>
      <TextField name="logo" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} value={draft.logo} onChange={(v) => set("logo", v)}>
        <Label>{t("services.fields.logo")}</Label>
        <Input dir="ltr" />
        <Description>{t("services.fields.logoHint")}</Description>
      </TextField>
      <div className="flex flex-wrap gap-x-6 gap-y-2">
        <Checkbox name="iranian" isSelected={draft.iranian} isDisabled={write.pending} onChange={(v) => set("iranian", v)}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            {t("services.fields.iranian")}
          </Checkbox.Content>
        </Checkbox>
        <Checkbox name="risk" isSelected={draft.risk} isDisabled={write.pending} onChange={(v) => set("risk", v)}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            {t("services.fields.risk")}
          </Checkbox.Content>
        </Checkbox>
      </div>
      {draft.iranian ? <p className="text-muted text-sm">{t("services.fields.iranianHint")}</p> : null}
      {write.message ? (
        <p role="alert" className="text-sm text-(--danger-text)" data-testid="service-error">
          {write.message}
        </p>
      ) : null}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button variant="tertiary" isDisabled={write.pending} onPress={onClose}>
          {c("cancel")}
        </Button>
        <PrimaryButton type="submit" isPending={write.pending} data-testid="service-add-submit">
          {t("services.add.submit")}
        </PrimaryButton>
      </div>
    </form>
  );
}

function Panel({slug, categories, onClose}: {slug: string; categories: ServiceCategory[]; onClose: () => void}) {
  const t = useTranslations("catalog");
  const c = useTranslations("common");
  const locale = useLocale();
  const query = useCatalogService(slug);
  const [editing, setEditing] = useState(false);
  if (query.isPending) return <BlockSkeleton height="h-64" label={t("services.panel.loading")} />;
  const s = query.data;
  if (!s) {
    return (
      <div className="flex flex-col gap-3" data-testid="service-missing">
        <p className="font-medium">{t("services.panel.missing")}</p>
        <Button variant="tertiary" className="self-end" onPress={onClose}>
          {c("close")}
        </Button>
      </div>
    );
  }
  const name = locale === "fa" ? s.name_fa : s.name_en;
  return (
    <div className="flex flex-col gap-5" data-testid={`service-panel-${s.slug}`} data-state={s.state}>
      <div className="flex items-center gap-3">
        <ServiceLogo service={s.slug} logo={s.logo} name={s.name_en} />
        <div className="flex min-w-0 flex-col">
          <span className="text-base font-medium">{name}</span>
          <Tech className="text-muted text-sm">{s.slug}</Tech>
        </div>
      </div>
      {editing ? (
        <EditForm service={s} categories={categories} onDone={() => setEditing(false)} />
      ) : (
        <Details service={s} categories={categories} onEdit={() => setEditing(true)} />
      )}
      <Domains service={s} />
      <div className="flex justify-end">
        <Button variant="tertiary" onPress={onClose}>
          {c("close")}
        </Button>
      </div>
    </div>
  );
}

function Details({service: s, categories, onEdit}: {service: ServiceDetail; categories: ServiceCategory[]; onEdit: () => void}) {
  const t = useTranslations("catalog");
  const locale = useLocale();
  const patch = usePatchService();
  const write = useGuardedWrite();
  const [confirm, setConfirm] = useState(false);
  const deprecated = s.state === "deprecated";
  async function setState() {
    const done = await write.run(() => patch.mutateAsync({slug: s.slug, body: {state: deprecated ? "available" : "deprecated"}}));
    if (done.done) {
      setConfirm(false);
      toast.success(t(deprecated ? "services.panel.restored" : "services.panel.deprecated", {name: s.name_en}));
    }
  }
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2" data-testid="service-chips">
        {deprecated ? <StateChip color="warning" icon="warning" label={t("services.state.deprecated")} /> : null}
        {s.iranian ? <StateChip color="accent" label={t("services.iranian")} /> : null}
        {s.origin === "admin" ? <StateChip color="default" label={t("services.origin.admin")} /> : null}
        {s.risk ? <StateChip color="warning" icon="warning" label={t("services.risk")} /> : null}
        {!s.name_fa_reviewed ? <StateChip color="warning" label={t("services.flags.name_unreviewed")} /> : null}
      </div>
      <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2">
        <Fact label={t("services.fields.category")}>{categoryName(categories, s.category_id, locale)}</Fact>
        <Fact label={t("services.fields.wire")}>
          <Tech>{s.wire_id}</Tech>
        </Fact>
        <Fact label={t("services.fields.nameEn")}>
          <span dir="ltr">{s.name_en}</span>
        </Fact>
        <Fact label={t("services.fields.nameFa")}>
          <span dir="rtl">{s.name_fa}</span>
        </Fact>
        <Fact label={t("services.fields.regions")}>
          {s.allowed_regions && s.allowed_regions.length > 0 ? <Tech>{s.allowed_regions.join(" ")}</Tech> : <span className="text-muted">{t("services.noRegions")}</span>}
        </Fact>
        <Fact label={t("services.fields.logo")}>{s.logo ? <Tech>{s.logo}</Tech> : <span className="text-muted">{t("services.noLogo")}</span>}</Fact>
      </dl>
      {write.message ? (
        <p role="alert" className="text-sm text-(--danger-text)" data-testid="service-error">
          {write.message}
        </p>
      ) : null}
      <div className="flex flex-wrap items-center gap-2">
        <Button size="sm" variant="secondary" onPress={onEdit} data-testid="service-edit">
          <Icon name="edit" className="size-4" />
          {t("services.panel.edit")}
        </Button>
        {confirm ? (
          <>
            <span className="text-sm">{t(deprecated ? "services.panel.restoreAsk" : "services.panel.deprecateAsk")}</span>
            <Button size="sm" variant={deprecated ? "secondary" : "danger"} isPending={write.pending} onPress={() => void setState()} data-testid="service-state-confirm">
              {t(deprecated ? "services.panel.restore" : "services.panel.deprecate")}
            </Button>
            <Button size="sm" variant="tertiary" isDisabled={write.pending} onPress={() => setConfirm(false)}>
              {t("services.panel.keep")}
            </Button>
          </>
        ) : (
          <Button size="sm" variant="tertiary" onPress={() => setConfirm(true)} data-testid="service-state">
            {t(deprecated ? "services.panel.restore" : "services.panel.deprecate")}
          </Button>
        )}
      </div>
      {!deprecated && confirm ? <p className="text-muted text-sm">{t("services.panel.deprecateText")}</p> : null}
      {deprecated ? (
        <p className="text-muted text-sm" data-testid="service-set-note">
          {t("services.panel.deprecatedSetNote")}
        </p>
      ) : null}
    </div>
  );
}

function EditForm({service: s, categories, onDone}: {service: ServiceDetail; categories: ServiceCategory[]; onDone: () => void}) {
  const t = useTranslations("catalog");
  const c = useTranslations("common");
  const patch = usePatchService();
  const write = useGuardedWrite();
  const options = useCategoryOptions(categories);
  const [form, setForm] = useState({name_en: s.name_en, name_fa: s.name_fa, category: s.category_id, logo: s.logo ?? "", regions: (s.allowed_regions ?? []).join(" "), iranian: s.iranian, risk: s.risk});
  const set = <K extends keyof typeof form>(key: K, value: (typeof form)[K]) => {
    setForm((f) => ({...f, [key]: value}));
    write.clear();
  };
  const regions = parseRegions(form.regions);
  const regionsBad = regions.some((r) => !/^[A-Z]{2}$/.test(r));
  const hasPersian = /[؀-ۿ]/.test(form.name_fa);
  // The add form refuses a name over NAME_MAX before the call; the edit form judges it the same way so the route is not the first to say so.
  const enBad = isBlankName(form.name_en) || isLongName(form.name_en);
  const faBad = !hasPersian || isLongName(form.name_fa);
  // The route takes a logo name and has no way to take one away (15.1), so an emptied field is refused here and not sent as nothing.
  const logoCleared = (s.logo ?? "") !== "" && stripInvisible(form.logo).trim() === "";

  async function submit() {
    // Only what changed is sent, so a field another admin moved is not written back from this form's old copy.
    const body: ServicePatch = {};
    const nameEn = cleanProse(form.name_en);
    const nameFa = cleanProse(form.name_fa);
    // The button is disabled for this, but Enter in a field submits the form too.
    if (enBad || faBad || logoCleared) return;
    const logo = stripInvisible(form.logo).trim();
    if (nameEn !== s.name_en) body.name_en = nameEn;
    if (nameFa !== s.name_fa) body.name_fa = nameFa;
    if (form.category !== s.category_id) body.category = form.category;
    if (logo !== (s.logo ?? "") && logo !== "") body.logo = logo;
    // An empty list is how the route clears the regions; a logo it cannot clear (logoCleared, which keeps the button off).
    if (JSON.stringify(regions) !== JSON.stringify(s.allowed_regions ?? [])) body.allowed_regions = regions;
    if (form.iranian !== s.iranian) body.iranian = form.iranian;
    if (form.risk !== s.risk) body.risk = form.risk;
    if (Object.keys(body).length === 0) return onDone();
    const done = await write.run(() => patch.mutateAsync({slug: s.slug, body}));
    if (done.done) {
      toast.success(t("services.panel.saved", {name: form.name_en}));
      onDone();
    }
  }

  return (
    <form
      className="flex flex-col gap-4"
      noValidate
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
      data-testid="service-edit-form"
    >
      <div className="grid gap-4 sm:grid-cols-2">
        <TextField name="name_en" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={enBad} value={form.name_en} onChange={(v) => set("name_en", v)}>
          <Label>{t("services.fields.nameEn")}</Label>
          <Input dir="ltr" maxLength={NAME_MAX} />
        </TextField>
        <TextField name="name_fa" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={faBad} value={form.name_fa} onChange={(v) => set("name_fa", v)}>
          <Label>{t("services.fields.nameFa")}</Label>
          <Input dir="rtl" maxLength={NAME_MAX} />
          <FieldError>{t("services.errors.name_fa")}</FieldError>
        </TextField>
      </div>
      <FieldSelect label={t("services.fields.category")} value={form.category} onChange={(v) => set("category", v)} options={options} isDisabled={write.pending} />
      <TextField name="regions" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={regionsBad} value={form.regions} onChange={(v) => set("regions", v)}>
        <Label>{t("services.fields.regions")}</Label>
        <Input dir="ltr" />
        <Description>{t("services.fields.regionsHint")}</Description>
        <FieldError>{t("services.errors.regions")}</FieldError>
      </TextField>
      <TextField name="logo" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} isInvalid={logoCleared} value={form.logo} onChange={(v) => set("logo", v)}>
        <Label>{t("services.fields.logo")}</Label>
        <Input dir="ltr" />
        <Description>{t("services.fields.logoHint")}</Description>
        <FieldError>{t("services.errors.logoCleared")}</FieldError>
      </TextField>
      <div className="flex flex-wrap gap-x-6 gap-y-2">
        <Checkbox name="iranian" isSelected={form.iranian} isDisabled={write.pending} onChange={(v) => set("iranian", v)}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            {t("services.fields.iranian")}
          </Checkbox.Content>
        </Checkbox>
        <Checkbox name="risk" isSelected={form.risk} isDisabled={write.pending} onChange={(v) => set("risk", v)}>
          <Checkbox.Content>
            <Checkbox.Control>
              <Checkbox.Indicator />
            </Checkbox.Control>
            {t("services.fields.risk")}
          </Checkbox.Content>
        </Checkbox>
      </div>
      {write.message ? (
        <p role="alert" className="text-sm text-(--danger-text)" data-testid="service-error">
          {write.message}
        </p>
      ) : null}
      <div className="flex flex-wrap items-center justify-end gap-2">
        <Button variant="tertiary" isDisabled={write.pending} onPress={onDone}>
          {c("cancel")}
        </Button>
        <PrimaryButton type="submit" isPending={write.pending} isDisabled={regionsBad || faBad || enBad || logoCleared} data-testid="service-edit-submit">
          {c("save")}
        </PrimaryButton>
      </div>
    </form>
  );
}

const ORIGINS = ["base", "import", "admin"] as const;

function Domains({service: s}: {service: ServiceDetail}) {
  const t = useTranslations("catalog");
  const edit = useEditServiceDomains();
  const write = useGuardedWrite();
  const [pattern, setPattern] = useState("");
  const [removing, setRemoving] = useState<string | null>(null);
  const cleaned = cleanPattern(pattern);

  async function add() {
    if (cleaned === "") return;
    const done = await write.run(() => edit.mutateAsync({slug: s.slug, body: {add: [{pattern: cleaned, kind: "domain"}]}}));
    if (done.done) {
      setPattern("");
      toast.success(t("services.domains.added", {name: cleaned}));
    }
  }
  async function remove(p: string) {
    const done = await write.run(() => edit.mutateAsync({slug: s.slug, body: {remove: [p]}}));
    if (done.done) setRemoving(null);
  }

  return (
    <section aria-labelledby="service-domains" className="flex flex-col gap-3" data-testid="service-domains">
      <h3 id="service-domains" className="text-sm font-medium">
        {t("services.domains.title", {count: s.domains.length})}
      </h3>
      {ORIGINS.map((origin) => {
        const rows = s.domains.filter((d) => d.origin === origin);
        if (rows.length === 0) return null;
        return (
          <div key={origin} className="flex flex-col gap-1" data-testid={`domains-${origin}`}>
            <h4 className="text-muted text-xs">{t(`services.domains.origin.${origin}`)}</h4>
            <ul className="divide-separator bg-default flex flex-col divide-y rounded-(--radius-box)">
              {rows.map((d) => (
                <DomainRow key={d.pattern} domain={d} removing={removing === d.pattern} pending={write.pending} onAsk={() => setRemoving(d.pattern)} onCancel={() => setRemoving(null)} onRemove={() => void remove(d.pattern)} />
              ))}
            </ul>
          </div>
        );
      })}
      <form
        className="flex items-end gap-2"
        noValidate
        onSubmit={(e) => {
          e.preventDefault();
          void add();
        }}
      >
        <TextField name="domain" variant="secondary" fullWidth autoComplete="off" isDisabled={write.pending} value={pattern} onChange={(v) => {
          setPattern(v);
          write.clear();
        }}>
          <Label>{t("services.domains.add")}</Label>
          <Input dir="ltr" placeholder={t("exampleDomain")} />
        </TextField>
        <Button type="submit" variant="secondary" isPending={write.pending} isDisabled={cleaned === ""} data-testid="domain-add">
          <Icon name="plus" className="size-4" />
          {t("services.domains.addButton")}
        </Button>
      </form>
      {write.message ? (
        <p role="alert" className="text-sm text-(--danger-text)" data-testid="domain-error">
          {write.message}
        </p>
      ) : null}
    </section>
  );
}

function DomainRow({domain: d, removing, pending, onAsk, onCancel, onRemove}: {domain: ServiceDomain; removing: boolean; pending: boolean; onAsk: () => void; onCancel: () => void; onRemove: () => void}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  return (
    <li className="flex flex-col gap-1 px-3 py-2" data-testid={`domain-${d.pattern}`} data-check={d.check}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          <Tech className="text-sm [overflow-wrap:anywhere]">{d.pattern}</Tech>
          {d.kind === "full" ? <StateChip color="default" label={t("services.domains.full")} /> : null}
          <StateChip color={d.check === "alive" ? "success" : d.check === "dead" ? "danger" : "default"} icon={d.check === "alive" ? "check" : d.check === "dead" ? "error" : "info"} label={t(`services.domains.check.${d.check}`)} />
        </div>
        {removing ? (
          <span className="flex items-center gap-2">
            <Button size="sm" variant="danger" isPending={pending} onPress={onRemove} data-testid={`domain-remove-confirm-${d.pattern}`}>
              {t("services.domains.removeConfirm")}
            </Button>
            <Button size="sm" variant="tertiary" isDisabled={pending} onPress={onCancel}>
              {t("services.panel.keep")}
            </Button>
          </span>
        ) : (
          <Button size="sm" variant="ghost" onPress={onAsk} aria-label={t("services.domains.removeLabel", {name: d.pattern})} data-testid={`domain-remove-${d.pattern}`}>
            <Icon name="trash" className="size-4" />
          </Button>
        )}
      </div>
      {d.check === "dead" && d.dead_since ? <p className="text-muted text-xs">{t("services.domains.deadSince", {when: format.relative(d.dead_since)})}</p> : null}
      {d.reregistered_at ? (
        <p className="text-xs text-(--warning-text)" data-testid={`domain-rereg-${d.pattern}`}>
          {t("services.domains.reregistered", {when: format.relative(d.reregistered_at)})}
        </p>
      ) : null}
    </li>
  );
}

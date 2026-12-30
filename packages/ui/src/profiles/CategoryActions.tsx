"use client";

import {AlertDialog, Button, Description, Dropdown, Label, Skeleton, toast} from "@heroui/react";
import {useBatchProfileServices, type Target} from "@ctrlz/api-client/hooks/services.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";
import {useMemo, useState} from "react";

import {DestinationsDialog} from "../destinations/DestinationsDialog.tsx";
import {useErrorText} from "../feedback/errorText.ts";
import {SectionError} from "../feedback/SectionError.tsx";
import {PrimaryButton} from "../forms/PrimaryButton.tsx";
import type {ServiceGroup} from "./servicesModel.ts";
import {useSelectionLocations} from "./useSelectionLocations.ts";

// PR-06, FE-06. The category header's "Set all to": Block, Bypass or Redirect for every service the profile has in the category, in one write
// through `services:batch` (op `set`), so thirty social services are one choice and not thirty. The batch takes one `enabled` for all of its
// slugs, so the services that are switched on and the ones that are switched off go as two batches, and each keeps its switch: a bulk change
// of the action does not turn a service on.
//
//   Block, Bypass   a confirmation first, since many rows change at once
//   Redirect        the Destinations dialog with the places that EVERY service of the category can reach (the same set as in Choose Service),
//                   and its Save is the confirmation. Not offered when a service of the category is never proxied (D42): the API would refuse
//                   the whole batch with `iranian_name`, so the menu says why and keeps the item off. Every refusal of the server is shown.

type Choice = "block" | "bypass" | "redirect";

export function CategoryActions({
  profileId,
  group,
  categoryName,
  readOnly,
  hasDestination,
}: {
  profileId: string;
  /** The whole category of the profile, never what a search left of it. */
  group: ServiceGroup;
  categoryName: string;
  readOnly: boolean;
  /** The profile has a place to redirect to at all (its Endpoints' locations, or Auto and Random). */
  hasDestination: boolean;
}) {
  const t = useTranslations("services");
  const r = useTranslations("rules");
  const c = useTranslations("common");
  const errorText = useErrorText();
  const batch = useBatchProfileServices();
  const [confirm, setConfirm] = useState<"block" | "bypass" | null>(null);
  const [redirecting, setRedirecting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  const rows = useMemo(() => group.items.map((i) => i.row), [group.items]);
  const slugs = useMemo(() => rows.map((row) => row.slug), [rows]);
  const order = useMemo(() => new Map(slugs.map((slug, i) => [slug, i] as const)), [slugs]);
  const neverProxied = group.items.some((i) => i.service !== undefined && !i.service.redirect_allowed);
  const where = useSelectionLocations(profileId, slugs, redirecting, order);

  const changing = (choice: Choice) => (choice === "redirect" ? rows : rows.filter((row) => row.action !== choice));

  /** Writes the choice. A service keeps its switch, so the switched-on and the switched-off go as two requests. */
  async function write(choice: Choice, target?: Target) {
    for (const enabled of [true, false]) {
      const part = changing(choice).filter((row) => row.enabled === enabled).map((row) => row.slug);
      if (part.length === 0) continue;
      await batch.mutateAsync(
        choice === "redirect" && target ? {profileId, op: "set", slugs: part, enabled, action: "redirect", target} : {profileId, op: "set", slugs: part, enabled, action: choice},
      );
    }
    toast.success(t("category.setAllDone", {count: changing(choice).length, action: r(`action.${choice}`)}));
  }

  const pick = (key: string) => {
    if (key === "redirect") {
      setError(null);
      setRedirecting(true);
    } else if (key === "block" || key === "bypass") {
      if (changing(key).length === 0) toast.info(t("category.setAllNothing", {action: r(`action.${key}`)}));
      else setConfirm(key);
    }
  };

  const redirectOff = neverProxied || !hasDestination;
  const choices: readonly Choice[] = ["block", "bypass", "redirect"];

  return (
    <>
      <Dropdown>
        <Button size="sm" variant="ghost" isDisabled={readOnly} aria-label={t("category.setAllAria", {category: categoryName})}>
          {t("category.setAll")}
          <Icon name="chevron" className="size-3.5 rotate-90" />
        </Button>
        <Dropdown.Popover placement="bottom end" className="min-w-56">
          <Dropdown.Menu aria-label={t("category.setAllAria", {category: categoryName})} disabledKeys={redirectOff ? ["redirect"] : []} onAction={(key) => pick(String(key))}>
            {choices.map((choice) => (
              <Dropdown.Item key={choice} id={choice} textValue={r(`action.${choice}`)}>
                <div className="flex min-w-0 flex-col gap-0.5">
                  <Label>{r(`action.${choice}`)}</Label>
                  {choice === "redirect" && redirectOff ? <Description>{neverProxied ? t("category.noRedirectNever") : t("category.noRedirectPlace")}</Description> : null}
                </div>
              </Dropdown.Item>
            ))}
          </Dropdown.Menu>
        </Dropdown.Popover>
      </Dropdown>

      <AlertDialog.Backdrop isOpen={confirm !== null} onOpenChange={(open) => !open && !batch.isPending && setConfirm(null)}>
        <AlertDialog.Container placement="center">
          <AlertDialog.Dialog className="sm:max-w-[400px]">
            <AlertDialog.CloseTrigger aria-label={c("close")} />
            {confirm ? (
              <>
                <AlertDialog.Header>
                  <AlertDialog.Icon status="warning">
                    <Icon name="warning" className="size-5" />
                  </AlertDialog.Icon>
                  <AlertDialog.Heading>{t("category.setAllTitle", {category: categoryName, action: r(`action.${confirm}`)})}</AlertDialog.Heading>
                </AlertDialog.Header>
                <AlertDialog.Body>
                  <p>{t("category.setAllText", {count: changing(confirm).length})}</p>
                </AlertDialog.Body>
                <AlertDialog.Footer>
                  <Button slot="close" variant="tertiary" isDisabled={batch.isPending}>
                    {c("cancel")}
                  </Button>
                  <PrimaryButton
                    isPending={batch.isPending}
                    onPress={() =>
                      void write(confirm).then(
                        () => setConfirm(null),
                        (e: unknown) => {
                          toast.danger(errorText(e));
                          setConfirm(null);
                        },
                      )
                    }
                  >
                    {t("category.setAllConfirm", {action: r(`action.${confirm}`)})}
                  </PrimaryButton>
                </AlertDialog.Footer>
              </>
            ) : null}
          </AlertDialog.Dialog>
        </AlertDialog.Container>
      </AlertDialog.Backdrop>

      <DestinationsDialog
        isOpen={redirecting}
        onClose={() => {
          setError(null);
          setRedirecting(false);
        }}
        source={{locations: where.locations, autoRandom: where.autoRandom}}
        subject={categoryName}
        isSaving={batch.isPending}
        error={error}
        notice={() =>
          where.error ? (
            <SectionError error={where.error} onRetry={where.retry} />
          ) : where.isPending ? (
            <div role="status" aria-label={t("choose.loading")} className="flex flex-col gap-2">
              <Skeleton className="h-9 w-full" />
            </div>
          ) : (
            <p className="text-muted text-sm">{t("category.redirectText", {count: rows.length})}</p>
          )
        }
        onSave={(target) => {
          setError(null);
          return write("redirect", target).then(
            () => setRedirecting(false),
            (e: unknown) => setError(e),
          );
        }}
      />
    </>
  );
}

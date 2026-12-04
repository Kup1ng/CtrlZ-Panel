"use client";

// Spec p2 9.3, WF "Filters" (T-144 to T-148, T-150, T-537): the 20 Native filters as card grids under a heading for each purpose (filtersModel FILTER_GROUPS), a switch and a mode menu on each card,
// the explanation of each filter in `helpPane=filter.<id>`, and the link to the 3rd Party page. Everything is written at once: P2 has no
// preview (T-147; the preview is P5's).

import {useCatalogFilters, useProfileFilters} from "@ctrlz/api-client/hooks/filters.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {useTranslations} from "next-intl";

import {CardGrid} from "../data/CardGrid.tsx";
import {useUrlDialog} from "../dialog/useUrlDialog.ts";
import {SectionEmpty} from "../feedback/SectionEmpty.tsx";
import {SectionError} from "../feedback/SectionError.tsx";
import {Alert} from "@heroui/react";

import {FilterGridSkeleton, ScreenStack, useSortedFilters} from "./FilterGridShell.tsx";
import {CatalogDeliveryNotice} from "./CatalogDeliveryNotice.tsx";
import {FilterKindNav, FilterTile} from "./FilterTile.tsx";
import {cardOf, groupFilters, manyFiltersOn, nativeFilters, onCount, thirdPartyFilters} from "./filtersModel.ts";
import {NewDomainsNotice} from "./NewDomainsNotice.tsx";
import {useProfileFrame} from "./ProfileFrameContext.tsx";
import {profileHref, thirdPartyHref} from "./profileRoutes.ts";
import {useFilterChanges} from "./useFilterChanges.ts";

export function ProfileFiltersScreen({profileId}: {profileId: string}) {
  const t = useTranslations("profiles");
  const format = useAppFormat();
  const {profile, readOnly} = useProfileFrame();
  const catalog = useCatalogFilters();
  const rows = useProfileFilters(profileId);
  const changes = useFilterChanges(profileId, rows.data);
  const help = useUrlDialog("helpPane");
  const native = nativeFilters(catalog.data);
  const sorted = useSortedFilters(native);
  const groups = groupFilters(sorted);

  if (catalog.isError || rows.isError) {
    return (
      <ScreenStack screen="profile-filters">
        <SectionError error={catalog.error ?? rows.error} onRetry={() => void Promise.all([catalog.refetch(), rows.refetch()])} />
      </ScreenStack>
    );
  }
  if (!catalog.data || !rows.data) {
    return (
      <ScreenStack screen="profile-filters">
        <FilterGridSkeleton label={t("filters.loading")} />
      </ScreenStack>
    );
  }

  return (
    <ScreenStack screen="profile-filters">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-medium" aria-live="polite">
          {t("filters.summary", {on: format.number(onCount(native, rows.data)), total: format.number(native.length)})}
        </h2>
        <FilterKindNav current="native" nativeHref={profileHref(profileId, "filters")} thirdPartyHref={thirdPartyHref(profileId)} />
      </div>
      <CatalogDeliveryNotice kind="filters" />
      {/* The live region stays in the page and only its content changes, so a reader hears it when the count crosses the threshold. */}
      <div role="status" data-testid="many-filters" className="empty:sr-only">
        {manyFiltersOn(onCount(native, rows.data), onCount(thirdPartyFilters(catalog.data), rows.data)) ? (
          <Alert status="warning">
            <Alert.Indicator />
            <Alert.Content>
              <Alert.Title>{t("filters.many.title")}</Alert.Title>
              <Alert.Description>{t("filters.many.text")}</Alert.Description>
            </Alert.Content>
          </Alert>
        ) : null}
      </div>
      {sorted.length === 0 ? (
        <SectionEmpty icon="filters" title={t("filters.empty")} description={t("filters.emptyText")} />
      ) : (
        groups.map((group) => {
          const groupName = t(`filters.groups.${group.id}`);
          const headingId = `filter-group-${group.id}`;
          return (
            <section key={group.id} aria-labelledby={headingId} data-group={group.id} className="flex flex-col gap-2">
              <p id={headingId} className="text-muted text-xs font-medium">
                {groupName}
              </p>
              <CardGrid label={t("filters.groupGrid", {group: groupName, name: profile.name})} columns="compact">
                {group.items.map(({filter, name}) => (
                  <FilterTile
                    key={filter.id}
                    card={cardOf(filter, rows.data)}
                    name={name}
                    readOnly={readOnly}
                    onToggle={(enabled) => changes.toggle(filter, enabled)}
                    onMode={(mode) => changes.setMode(filter, mode)}
                    onInfo={() => help.open(`filter.${filter.id}`)}
                  />
                ))}
              </CardGrid>
            </section>
          );
        })
      )}
      <NewDomainsNotice isOpen={changes.notice} onClose={changes.closeNotice} />
    </ScreenStack>
  );
}

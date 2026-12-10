"use client";

import {normalizeFaSearch} from "@ctrlz/i18n/digits.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, ListBox, Popover, SearchField, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useMemo, useState, type ReactNode} from "react";

// One filter of the Activity Log toolbar (spec p5-analytics 8.7): a button with the filter's name and how many values it holds, and a menu with
// a search and a list of ticks. Several values may be ticked (up to the 20 the route takes). The search finds a value by its name or by its
// second line (the Filter menu finds a filter by a mode's name), and folds the Persian letters and digits the way the rest of the app does.

export type FilterOption = {
  id: string;
  /** What the option says. */
  label: ReactNode;
  /** The plain text of the option: its name for a screen reader, and what the search matches first. */
  textValue: string;
  /** A second line under the name, for example the modes of a filter. It is searched too. */
  description?: string;
};

const fold = (s: string) => normalizeFaSearch(s).toLocaleLowerCase();

export function FilterMenu({
  label,
  options,
  selected,
  onChange,
  isLoading = false,
  isDisabled = false,
  hint,
  searchable = true,
  testId,
  onOpen,
}: {
  label: string;
  options: readonly FilterOption[];
  selected: readonly string[];
  onChange: (ids: string[]) => void;
  isLoading?: boolean;
  isDisabled?: boolean;
  /** Why the menu is disabled, or a line under the list. */
  hint?: string;
  searchable?: boolean;
  testId?: string;
  /** The menu opened: a caller that reads its options lazily starts reading. */
  onOpen?: () => void;
}) {
  const t = useTranslations("analytics");
  const [term, setTerm] = useState("");
  const shown = useMemo(() => {
    const needle = fold(term.trim());
    return needle === "" ? options : options.filter((o) => fold(`${o.textValue} ${o.description ?? ""}`).includes(needle));
  }, [options, term]);
  const count = selected.length;

  return (
    <Popover
      onOpenChange={(open) => {
        if (open) onOpen?.();
        else setTerm("");
      }}
    >
      <Button size="sm" variant={count > 0 ? "secondary" : "tertiary"} isDisabled={isDisabled} aria-label={count > 0 ? t("log.filter.buttonSelected", {name: label, count}) : label} data-testid={testId}>
        <span>{label}</span>
        {count > 0 ? <span className="bg-accent text-accent-foreground rounded-full px-1.5 text-xs">{count}</span> : null}
        <Icon name="chevron" className="size-3.5 rotate-90" />
      </Button>
      <Popover.Content className="w-72 max-w-[calc(100vw-2rem)]" placement="bottom">
        <Popover.Dialog className="flex flex-col gap-2 p-2" aria-label={label}>
          {searchable ? (
            <SearchField aria-label={t("log.filter.search", {name: label})} value={term} onChange={setTerm}>
              <SearchField.Group>
                <SearchField.SearchIcon>
                  <Icon name="search" className="size-4" />
                </SearchField.SearchIcon>
                <SearchField.Input placeholder={t("log.filter.searchPlaceholder")} />
                <SearchField.ClearButton />
              </SearchField.Group>
            </SearchField>
          ) : null}
          {isLoading ? (
            <div role="status" aria-label={t("stats.state.loading")} className="flex flex-col gap-1.5">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : shown.length === 0 ? (
            <p className="text-muted px-2 py-3 text-sm" role="status">
              {options.length === 0 ? t("log.filter.none") : t("log.filter.noMatch")}
            </p>
          ) : (
            <div data-testid={testId ? `${testId}-list` : undefined}>
            <ListBox
              aria-label={label}
              selectionMode="multiple"
              // React Aria clears the ticks on Escape by default, so the key that is meant to close the menu dropped the filter just chosen (T-295).
              escapeKeyBehavior="none"
              selectedKeys={new Set(selected)}
              onSelectionChange={(keys) => {
                // Only the options on show are in `keys` when a search is typed, so a tick that the search hides is kept as it was.
                const visible = new Set(shown.map((o) => o.id));
                const next = keys === "all" ? shown.map((o) => o.id) : [...keys].map(String);
                onChange([...selected.filter((id) => !visible.has(id)), ...next.filter((id) => visible.has(id))]);
              }}
              className="max-h-72 overflow-y-auto"
            >
              {shown.map((o) => (
                <ListBox.Item key={o.id} id={o.id} textValue={o.textValue}>
                  <span className="flex min-w-0 flex-col">
                    <span className="truncate">{o.label}</span>
                    {o.description ? <span className="text-muted truncate text-xs">{o.description}</span> : null}
                  </span>
                  <ListBox.ItemIndicator />
                </ListBox.Item>
              ))}
            </ListBox>
            </div>
          )}
          {hint ? <p className="text-muted px-2 text-xs">{hint}</p> : null}
          {count > 0 ? (
            <Button size="sm" variant="ghost" onPress={() => onChange([])}>
              {t("log.filter.clear")}
            </Button>
          ) : null}
        </Popover.Dialog>
      </Popover.Content>
    </Popover>
  );
}

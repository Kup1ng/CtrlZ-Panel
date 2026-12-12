"use client";

import {Button, Dropdown, Label, SearchField, Tooltip} from "@heroui/react";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import type {GeneralIconName} from "@ctrlz/icons/hugeicons.ts";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState, type ReactNode} from "react";

import type {HelpKey} from "./SectionHelp.tsx";
import {useUrlDialog} from "../dialog/useUrlDialog.ts";
import {PrimaryButton} from "../forms/PrimaryButton.tsx";

// T-116, spec 8.4. One row: icon, title, a one-line subtitle, the help button;
// then, at the end, search, the three-dot menu and "+". A button renders only
// when it has something to do, so there is never a dead button or an empty menu.

export type HeaderAction = {
  id: string;
  label: string;
  icon?: GeneralIconName;
  variant?: "default" | "danger";
  /**
   * A page whose menu would hold this one action shows it as a button of its own (it needs an icon): two presses for one
   * action is a cost, and the header must not change shape when the menu appears. Ignored when the menu has other items.
   */
  direct?: boolean;
  onAction: () => void;
};

export type PageHeaderProps = {
  icon: GeneralIconName;
  title: string;
  subtitle?: string;
  helpKey?: HelpKey;
  /** Renders the three-dot menu, when not empty. */
  actions?: HeaderAction[];
  /** Renders the search button, and on small screens an always-visible field (T-115). */
  onSearch?: (query: string) => void;
  /** What this page's search matches ("Phone number, from the start"); the generic "Search" is for a page that has not said. */
  searchPlaceholder?: string;
  /** The page holds the query itself (so it can clear it from an empty state); the fields then show this value instead of their own. */
  searchValue?: string;
  /** Renders "+". */
  onCreate?: () => void;
  /** Names the "+" button for screen readers, for example "Create user". */
  createLabel?: string;
  /** Profile pages put the ProfileSwitcher here (T-123). */
  leading?: ReactNode;
};

// One query lives in PageHeader and both fields (inline from md, under the title below it) show it,
// so typing in one is never invisible in the other and the screen's filter can always be traced to a field.
function HeaderSearch({value, onSearch, className, focusOnMount, placeholder}: {value: string; onSearch: (q: string) => void; className?: string; focusOnMount?: boolean; placeholder?: string}) {
  const t = useTranslations("shell");
  const input = useRef<HTMLInputElement>(null);
  // The field opens from a button press, so focus follows the user's own action.
  useEffect(() => {
    if (focusOnMount) input.current?.focus();
  }, [focusOnMount]);
  return (
    <SearchField aria-label={t("header.search")} className={className} value={value} onChange={onSearch}>
      <SearchField.Group>
        <SearchField.SearchIcon>
          <Icon name="search" className="size-4" />
        </SearchField.SearchIcon>
        <SearchField.Input ref={input} placeholder={placeholder ?? t("header.searchPlaceholder")} />
        <SearchField.ClearButton />
      </SearchField.Group>
    </SearchField>
  );
}

function IconTip({label, children}: {label: string; children: ReactNode}) {
  return (
    <Tooltip delay={400}>
      {children}
      <Tooltip.Content>{label}</Tooltip.Content>
    </Tooltip>
  );
}

export function PageHeader({icon, title, subtitle, helpKey, actions, onSearch, searchPlaceholder, searchValue, onCreate, createLabel, leading}: PageHeaderProps) {
  const t = useTranslations("shell");
  const help = useUrlDialog("helpPane");
  const [searchOpen, setSearchOpen] = useState(false);
  const [ownQuery, setQuery] = useState("");
  const query = searchValue ?? ownQuery;
  const hasActions = !!actions && actions.length > 0;
  const lone = hasActions && actions.length === 1 && actions[0]!.direct && actions[0]!.icon ? actions[0]! : null;

  const change = (next: string) => {
    setQuery(next);
    onSearch?.(next);
  };
  // A filter with no field on screen is the trap: closing the field drops the query, and a query typed
  // in the phone field keeps the desktop field open when the window grows.
  const showInline = searchOpen || query !== "";
  const toggleSearch = () => {
    if (showInline) {
      setSearchOpen(false);
      if (query !== "") change("");
    } else {
      setSearchOpen(true);
    }
  };

  return (
    <header className="page-header">
      <div className="page-header__row">
        {leading ? <div className="page-header__leading">{leading}</div> : null}
        <span className="page-header__icon" aria-hidden="true">
          <Icon name={icon} className="size-5" />
        </span>
        <div className="page-header__text">
          {/* The text is cut to one line from md up; the title attribute keeps the rest reachable by a pointer, and a phone wraps the subtitle (shell.css). */}
          <h1 className="page-header__title" title={title}>
            {title}
          </h1>
          {subtitle ? (
            <p className="page-header__subtitle" title={subtitle}>
              {subtitle}
            </p>
          ) : null}
        </div>
        {helpKey ? (
          <IconTip label={t("header.help")}>
            <Button isIconOnly size="sm" variant="ghost" aria-label={t("header.help")} onPress={() => help.open(helpKey)}>
              <Icon name="help" className="size-5" />
            </Button>
          </IconTip>
        ) : null}

        <div className="page-header__tools">
          {onSearch && showInline ? <HeaderSearch focusOnMount={searchOpen} value={query} className="page-header__search-inline" onSearch={change} placeholder={searchPlaceholder} /> : null}
          {onSearch ? (
            <span className="page-header__search-button">
              <IconTip label={t("header.search")}>
                <Button
                  isIconOnly
                  variant="outline"
                  aria-label={t("header.search")}
                  aria-expanded={showInline}
                  onPress={toggleSearch}
                >
                  <Icon name="search" className="size-5" />
                </Button>
              </IconTip>
            </span>
          ) : null}
          {lone ? (
            <IconTip label={lone.label}>
              <Button isIconOnly variant="outline" aria-label={lone.label} onPress={lone.onAction}>
                <Icon name={lone.icon!} className="size-5" />
              </Button>
            </IconTip>
          ) : hasActions ? (
            <Dropdown>
              <IconTip label={t("header.more")}>
                <Button isIconOnly variant="outline" aria-label={t("header.more")}>
                  <Icon name="more" className="size-5" />
                </Button>
              </IconTip>
              <Dropdown.Popover placement="bottom end">
                <Dropdown.Menu
                  aria-label={t("header.more")}
                  onAction={(key) => actions.find((a) => a.id === String(key))?.onAction()}
                >
                  {actions.map((a) => (
                    <Dropdown.Item key={a.id} id={a.id} textValue={a.label} variant={a.variant}>
                      {a.icon ? <Icon name={a.icon} className="size-4 shrink-0" /> : null}
                      <Label>{a.label}</Label>
                    </Dropdown.Item>
                  ))}
                </Dropdown.Menu>
              </Dropdown.Popover>
            </Dropdown>
          ) : null}
          {onCreate ? (
            <IconTip label={createLabel ?? t("header.create")}>
              <PrimaryButton
                isIconOnly
                aria-label={createLabel ?? t("header.create")}
                onPress={onCreate}
              >
                <Icon name="plus" className="size-5" />
              </PrimaryButton>
            </IconTip>
          ) : null}
        </div>
      </div>

      {/* Below md the field is always there, and the button above is hidden (T-115). */}
      {onSearch ? <HeaderSearch value={query} className="page-header__search-mobile" onSearch={change} placeholder={searchPlaceholder} /> : null}
    </header>
  );
}

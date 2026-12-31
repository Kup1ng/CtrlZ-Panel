"use client";

import {usePlans} from "@ctrlz/api-client/admin/hooks/plans.ts";
import {USER_SORTS, USER_STATUSES, useUsers, type AdminUserRow, type UserFilter, type UserSort, type UserStatus} from "@ctrlz/api-client/admin/hooks/users.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Button, buttonVariants, Chip, Switch} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {Tech} from "../../data/Tech.tsx";
import {useUrlDialog} from "../../dialog/useUrlDialog.ts";
import {stripInvisible} from "../../forms/invisible.ts";
import {PrimaryButton} from "../../forms/PrimaryButton.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {useTranslations} from "next-intl";
import {useEffect, useMemo, useState} from "react";

import {FieldSelect} from "../shared/FieldSelect.tsx";
import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {CreateUserDialog} from "./CreateUserDialog.tsx";
import {isPhonePrefix} from "./phonePrefix.ts";

// Spec 13.1, T-327. Users, newest first, found by a phone prefix. No log data (D19): the list says who exists, when they
// came and whether a one-time password is still waiting, and nothing about what they do. Create is the `+` of the header,
// bound to `?dialog=createUser`; the one-time password of the new user is state-only and never in the address.

const SEARCH_DELAY_MS = 300;
/** The API's bound for the prefix (`maxLength: 32`). */
const MAX_PREFIX = 32;

const STATUS_COLOR = {active: "success", suspended: "danger", deleting: "warning"} as const;
/** "Any" in a filter select: the closed value that stands for no filter, since a Select holds a key and not nothing. */
const ANY = "any";

export function UsersPage() {
  const t = useTranslations("admin");
  const p = useTranslations("p7");
  const format = useAppFormat();
  const dialog = useUrlDialog("dialog");
  const [typed, setTyped] = useState("");
  const [query, setQuery] = useState("");
  // p7-admin-ops 5.1: the list is narrowed by status, plan, held, erasing and an order. They are the page's state and not the address, as the search is.
  const [status, setStatus] = useState<UserStatus | typeof ANY>(ANY);
  const [planId, setPlanId] = useState<string>(ANY);
  const [held, setHeld] = useState(false);
  const [erasing, setErasing] = useState(false);
  const [sort, setSort] = useState<UserSort>("created_desc");
  const plans = usePlans();
  const filter: UserFilter = {
    ...(status !== ANY ? {status} : {}),
    ...(planId !== ANY ? {plan_id: planId} : {}),
    ...(held ? {held: true} : {}),
    ...(erasing ? {erasing: true} : {}),
    ...(sort !== "created_desc" ? {sort} : {}),
  };
  const filtered = Object.keys(filter).length > 0;

  // A request per key press would be a request per letter of a number; the field waits for a pause.
  useEffect(() => {
    const timer = setTimeout(() => setQuery(typed), SEARCH_DELAY_MS);
    return () => clearTimeout(timer);
  }, [typed]);

  // Text that cannot start a mobile number is not sent (the API would answer 400). If it is sent anyway, because this copy
  // of the rule drifted from the server one, that 400 is the same answer: "not a number", not a failure to retry (wp10-r2-1).
  const sendable = isPhonePrefix(query);
  const users = useUsers(query, sendable, filter);
  const notNumber = query !== "" && (!sendable || hasCode(users.error, "validation_failed"));
  // The rows of the last search are dimmed while the next one loads, and during the pause before it is asked (the grid says it is busy, so a typed number is never met by a silent page).
  const grid = notNumber
    ? {...gridState(users), rows: [], isPending: false, error: null, hasNextPage: false, isNextPageError: false, isBusy: false}
    : {...gridState(users), isBusy: users.isPlaceholderData || typed !== query};

  const columns = useMemo<DataGridColumn<AdminUserRow>[]>(
    () => [
      {id: "phone", isRowHeader: true, header: t("users.columns.phone"), minWidth: 170, cell: (u) => (
          <Link href={`/users/${u.tenant_id}`} className="underline-offset-2 hover:underline" data-testid={`user-link-${u.tenant_id}`}>
            <Tech className="text-sm">{u.phone_e164}</Tech>
          </Link>
        ),
      },
      {id: "plan", header: p("users.columns.plan"), minWidth: 130, cell: (u) => (u.plan_name ? <bdi dir="auto" className="text-sm">{u.plan_name}</bdi> : <span className="text-muted text-sm">{t("users.never")}</span>)},
      {
        id: "status",
        header: t("users.columns.status"),
        minWidth: 190,
        cell: (u) => (
          <span className="flex flex-wrap items-center gap-1.5">
            <Chip size="sm" variant="soft" color={(STATUS_COLOR as Record<string, "success" | "danger" | "warning">)[u.tenant_status] ?? "default"}>
              <Chip.Label>{p.has(`users.status.${u.tenant_status}` as never) ? p(`users.status.${u.tenant_status}` as never) : u.tenant_status}</Chip.Label>
            </Chip>
            {u.admin_hold ? (
              <Chip size="sm" variant="soft" color="danger">
                <Chip.Label>{p("users.held")}</Chip.Label>
              </Chip>
            ) : null}
            {u.one_time_password_expires_at ? (
              <Chip size="sm" variant="soft" color="warning">
                <Chip.Label>{t("users.oneTime")}</Chip.Label>
              </Chip>
            ) : null}
          </span>
        ),
      },
      {id: "created", header: t("users.columns.created"), minWidth: 160, cell: (u) => <span className="text-muted text-sm">{format.dateTime(u.created_at)}</span>},
      {
        id: "lastLogin",
        header: t("users.columns.lastLogin"),
        minWidth: 160,
        cell: (u) => <span className="text-muted text-sm">{u.last_login_at ? format.dateTime(u.last_login_at) : t("users.never")}</span>,
      },
    ],
    [t, p, format],
  );

  return (
    <>
      <PageHeader
        icon="users"
        title={t("pages.users.title")}
        subtitle={t("pages.users.subtitle")}
        onSearch={(value) => setTyped(stripInvisible(value).slice(0, MAX_PREFIX))}
        searchPlaceholder={t("users.searchPlaceholder")}
        searchValue={typed}
        onCreate={() => dialog.open("createUser")}
        createLabel={t("users.create.open")}
      />
      <div className="mb-4 flex flex-wrap items-end gap-3" role="group" aria-label={p("users.filters.label")} data-testid="users-filters">
        <div className="min-w-40">
          <FieldSelect
            name="status"
            label={p("users.filters.status")}
            value={status}
            onChange={(next) => setStatus(next as UserStatus | typeof ANY)}
            options={[{id: ANY, label: p("users.filters.any"), textValue: p("users.filters.any")}, ...USER_STATUSES.map((id) => ({id, label: p(`users.status.${id}`), textValue: p(`users.status.${id}`)}))]}
          />
        </div>
        <div className="min-w-40">
          <FieldSelect
            name="plan"
            label={p("users.filters.plan")}
            value={planId}
            onChange={setPlanId}
            options={[{id: ANY, label: p("users.filters.any"), textValue: p("users.filters.any")}, ...(plans.data?.items ?? []).map((p) => ({id: p.id, label: <bdi dir="auto">{p.name}</bdi>, textValue: p.name}))]}
          />
        </div>
        <div className="min-w-40">
          <FieldSelect
            name="sort"
            label={p("users.filters.sort")}
            value={sort}
            onChange={(next) => setSort(next as UserSort)}
            options={USER_SORTS.map((id) => ({id, label: p(`users.sort.${id}`), textValue: p(`users.sort.${id}`)}))}
          />
        </div>
        <Switch isSelected={held} onChange={setHeld} data-testid="filter-held">
          <Switch.Content className="text-sm">
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
            {p("users.filters.held")}
          </Switch.Content>
        </Switch>
        <Switch isSelected={erasing} onChange={setErasing} data-testid="filter-erasing">
          <Switch.Content className="text-sm">
            <Switch.Control>
              <Switch.Thumb />
            </Switch.Control>
            {p("users.filters.erasing")}
          </Switch.Content>
        </Switch>
        <Link href="/erasures" className={buttonVariants({variant: "ghost", size: "sm", className: "ms-auto"})} data-testid="to-erasures">
          {p("users.erasuresLink")}
        </Link>
      </div>
      <PagedGrid
        {...grid}
        label={t("users.gridLabel")}
        columns={columns}
        getRowId={(u) => `${u.tenant_id}:${u.user_id}`}
        empty={
          query === "" && !filtered
            ? {
                icon: "users",
                title: t("users.empty.title"),
                description: t("users.empty.text"),
                action: <PrimaryButton onPress={() => dialog.open("createUser")}>{t("users.create.open")}</PrimaryButton>,
              }
            : {
                icon: "search",
                title: t("users.empty.searchTitle"),
                description: t(notNumber ? "users.empty.notNumberText" : "users.empty.searchText"),
                // The query is set at once as well, so the list does not wait out the pause to come back.
                action: (
                  <Button
                    variant="secondary"
                    onPress={() => {
                      setTyped("");
                      setQuery("");
                      setStatus(ANY);
                      setPlanId(ANY);
                      setHeld(false);
                      setErasing(false);
                      setSort("created_desc");
                    }}
                  >
                    {t("users.empty.clearSearch")}
                  </Button>
                ),
              }
        }
      />
      <CreateUserDialog dialog={dialog} />
    </>
  );
}

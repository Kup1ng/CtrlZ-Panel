import {infiniteQueryOptions, keepPreviousData, useInfiniteQuery, useMutation, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {filterKey} from "../../hooks/support.ts";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";

// Spec 13.1 and p7-admin-ops 5.1. Users, found by a phone prefix or an exact id and narrowed by the filters of 5.1. No log data (D19).

type S = components["schemas"];
export type AdminUserRow = S["AdminUserRow"];
export type CreateUserRequest = S["CreateUserRequest"];
export type UserCreated = S["UserCreated"];

export const USERS_PAGE_SIZE = 50;

export const USER_SORTS = ["created_desc", "created_asc", "last_login_desc"] as const;
export type UserSort = (typeof USER_SORTS)[number];
export const USER_STATUSES = ["active", "suspended", "deleting"] as const;
export type UserStatus = (typeof USER_STATUSES)[number];

/** The filters of the list. An absent value, and `false`, filter nothing: the API treats a missing flag and false alike. */
export type UserFilter = {status?: UserStatus; plan_id?: string; held?: boolean; erasing?: boolean; sort?: UserSort};

export const userKeys = {
  all: ["admin", "users"] as const,
  list: (q: string, filter: string) => ["admin", "users", "list", q, filter] as const,
};

export const usersQueryOptions = (q: string, filter: UserFilter = {}) =>
  infiniteQueryOptions({
    queryKey: userKeys.list(q, filterKey(filter)),
    queryFn: async ({pageParam, signal}) =>
      required(
        await adminApi.GET("/users", {
          params: {
            query: {
              ...(q ? {q} : {}),
              ...(filter.status ? {status: filter.status} : {}),
              ...(filter.plan_id ? {plan_id: filter.plan_id} : {}),
              ...(filter.held ? {held: true} : {}),
              ...(filter.erasing ? {erasing: true} : {}),
              ...(filter.sort ? {sort: filter.sort} : {}),
              cursor: pageParam,
              limit: USERS_PAGE_SIZE,
            },
          },
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

/**
 * `q` is the phone prefix as typed: the API reads every accepted form of a number. `enabled` is false for text that cannot
 * start a number, which the API would refuse with 400 validation_failed (the page says "not a number" instead).
 */
export function useUsers(q: string, enabled = true, filter: UserFilter = {}) {
  // The rows of the last search stay on the grid, dimmed, while the next one loads: only the first load shows the skeleton.
  return useInfiniteQuery({...usersQueryOptions(q.trim(), filter), enabled, placeholderData: keepPreviousData});
}

/**
 * `POST /users`. The answer holds the one-time password, shown once: the caller moves it into its own state at
 * once and resets the mutation, so nothing of it stays in the cache.
 */
export function useCreateUser() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: CreateUserRequest) => required(await adminApi.POST("/users", {body})),
    // Not returned: TanStack awaits what onSuccess returns, and an invalidation resolves only when every loaded page of the
    // list has been fetched again, so the one-time password, which exists and cannot be shown again, would wait behind an
    // unrelated refresh (and be lost if the admin closed the dialog meanwhile) (wp10-r6-2).
    onSuccess: () => {
      void queryClient.invalidateQueries({queryKey: userKeys.all});
    },
  });
}

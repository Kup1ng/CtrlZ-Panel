import {infiniteQueryOptions, keepPreviousData, useInfiniteQuery, useMutation, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";

// Spec 13.2, D67. Invites. A list never holds a link; the link comes once, from the create call.

type S = components["schemas"];
export type InviteRow = S["InviteRow"];
export type CreateInviteRequest = S["CreateInviteRequest"];
export type InviteCreated = S["InviteCreated"];

export const INVITE_TTL_DEFAULT_HOURS = 72;
export const INVITE_TTL_MAX_HOURS = 720;

export const INVITE_STATES = ["pending", "used", "revoked", "expired"] as const;
export type InviteState = (typeof INVITE_STATES)[number];

// p7-admin-ops 5.6: the list takes a state filter. `all` is the prefix every key starts with, so one invalidation refreshes every filter.
export const inviteKeys = {all: ["admin", "invites"] as const, list: (state: string) => ["admin", "invites", "list", state] as const};

export const invitesQueryOptions = (state: InviteState | "" = "") =>
  infiniteQueryOptions({
    queryKey: inviteKeys.list(state),
    queryFn: async ({pageParam, signal}) =>
      required(await adminApi.GET("/invites", {params: {query: {...(state ? {state} : {}), cursor: pageParam, limit: 50}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

export function useInvites(state: InviteState | "" = "") {
  return useInfiniteQuery({...invitesQueryOptions(state), placeholderData: keepPreviousData});
}

export function useCreateInvite() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: CreateInviteRequest) => required(await adminApi.POST("/invites", {body})),
    // Not returned, for the same reason as useCreateUser: the invite link is shown once and must not wait for the list (wp10-r6-2).
    onSuccess: () => {
      void queryClient.invalidateQueries({queryKey: inviteKeys.all});
    },
  });
}

export function useRevokeInvite() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => {
      await adminApi.DELETE("/invites/{id}", {params: {path: {id}}});
    },
    onSettled: () => queryClient.invalidateQueries({queryKey: inviteKeys.all}),
  });
}

/**
 * `POST /invites/{id}:renew` (p7-admin-ops 5.6): revokes a pending or expired invite and makes a new one for the same phone in one
 * transaction. The answer is the `InviteCreated` of `POST /invites`, so its link is shown once, like the first one.
 */
export function useRenewInvite() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (id: string) => required(await adminApi.POST("/invites/{id}:renew", {params: {path: {id}}})),
    // Not returned, for the same reason as useCreateInvite: the link must not wait for the list.
    onSuccess: () => {
      void queryClient.invalidateQueries({queryKey: inviteKeys.all});
    },
  });
}

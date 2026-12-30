import {infiniteQueryOptions, keepPreviousData, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {filterKey} from "../../hooks/support.ts";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";

// p7-admin-ops 8.2. The feedback inbox. A row holds the first 200 characters; the item holds the whole message and the context the tenant agreed
// to send. Both name `reported_domain`, never `domain` (D19). A status move and a reply name the `updated_at` the page read.

type S = components["schemas"];
export type AdminFeedbackRow = S["AdminFeedbackRow"];
export type AdminFeedbackItem = S["AdminFeedbackItem"];
export type AdminFeedbackContext = S["AdminFeedbackContext"];

export const FEEDBACK_KINDS = ["false_positive", "false_negative", "feature", "contact"] as const;
export const FEEDBACK_STATUSES = ["new", "read", "replied", "closed"] as const;
export type FeedbackKind = (typeof FEEDBACK_KINDS)[number];
export type FeedbackStatus = (typeof FEEDBACK_STATUSES)[number];
export type FeedbackFilter = {kind?: FeedbackKind; status?: FeedbackStatus; tenant_id?: string};

export const feedbackKeys = {
  all: ["admin", "feedback"] as const,
  list: (filter: string) => ["admin", "feedback", "list", filter] as const,
  item: (tenantId: string, id: string) => ["admin", "feedback", "item", tenantId, id] as const,
};

export const feedbackQueryOptions = (filter: FeedbackFilter = {}) =>
  infiniteQueryOptions({
    queryKey: feedbackKeys.list(filterKey(filter)),
    queryFn: async ({pageParam, signal}) =>
      required(
        await adminApi.GET("/feedback", {
          params: {query: {...(filter.kind ? {kind: filter.kind} : {}), ...(filter.status ? {status: filter.status} : {}), ...(filter.tenant_id ? {tenant_id: filter.tenant_id} : {}), cursor: pageParam, limit: 50}},
          signal,
        }),
      ),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

export function useAdminFeedback(filter: FeedbackFilter) {
  return useInfiniteQuery({...feedbackQueryOptions(filter), placeholderData: keepPreviousData});
}

export const feedbackItemQueryOptions = (tenantId: string, id: string) =>
  queryOptions({
    queryKey: feedbackKeys.item(tenantId, id),
    queryFn: async ({signal}) => required(await adminApi.GET("/tenants/{tenant_id}/feedback/{feedback_id}", {params: {path: {tenant_id: tenantId, feedback_id: id}}, signal})),
    retry: shouldRetry,
  });

export function useAdminFeedbackItem(tenantId: string, id: string, enabled = true) {
  return useQuery({...feedbackItemQueryOptions(tenantId, id), enabled});
}

function useAfterFeedbackWrite(tenantId: string, id: string) {
  const queryClient = useQueryClient();
  return (item: AdminFeedbackItem) => {
    queryClient.setQueryData(feedbackKeys.item(tenantId, id), item);
    void queryClient.invalidateQueries({queryKey: feedbackKeys.all});
  };
}

/** `read` or `closed`. A move that is not allowed from the state the page read, or a changed `updated_at`, is 409 `conflict`. */
export function useSetFeedbackStatus(tenantId: string, id: string) {
  const done = useAfterFeedbackWrite(tenantId, id);
  return useMutation({
    mutationFn: async (body: S["SetFeedbackStatusRequest"]) =>
      required(await adminApi.PUT("/tenants/{tenant_id}/feedback/{feedback_id}", {params: {path: {tenant_id: tenantId, feedback_id: id}}, body})),
    onSuccess: done,
  });
}

export function useReplyFeedback(tenantId: string, id: string) {
  const done = useAfterFeedbackWrite(tenantId, id);
  return useMutation({
    mutationFn: async (body: S["ReplyFeedbackRequest"]) =>
      required(await adminApi.POST("/tenants/{tenant_id}/feedback/{feedback_id}:reply", {params: {path: {tenant_id: tenantId, feedback_id: id}}, body})),
    onSuccess: done,
  });
}

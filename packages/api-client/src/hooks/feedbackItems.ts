import {infiniteQueryOptions, useInfiniteQuery} from "@tanstack/react-query";

import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";

// p7-admin-ops 8.2. The tenant's own messages to the owner of the service with their state and the owner's reply: `GET /feedback` (session, 50 a page).
// `POST /feedback` is the one of `apiTokens.ts` (`useSendFeedback`), unchanged and 20 a day.

export type FeedbackItem = components["schemas"]["FeedbackItem"];

export const feedbackItemKeys = {all: ["feedback", "mine"] as const};

export const feedbackItemsQueryOptions = () =>
  infiniteQueryOptions({
    queryKey: feedbackItemKeys.all,
    queryFn: async ({pageParam, signal}) => required(await api.GET("/feedback", {params: {query: {cursor: pageParam, limit: 50}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

export function useFeedbackItems() {
  return useInfiniteQuery(feedbackItemsQueryOptions());
}

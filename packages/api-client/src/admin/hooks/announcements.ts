import {infiniteQueryOptions, keepPreviousData, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";

// p7-admin-ops 8.1 and 8.3. Announcements (plain prose, no markup), their reach, and the analytics maintenance banner.

type S = components["schemas"];
export type AdminAnnouncement = S["AdminAnnouncement"];
export type AnnouncementWrite = S["AnnouncementWrite"];
export type AnnouncementReach = S["AnnouncementReach"];
export type MaintenanceSettings = S["MaintenanceSettings"];
export type MaintenanceRequest = S["MaintenanceRequest"];

/** The states a list can be asked for. A row also reads `cancelled`, which no list filter returns (a cancelled announcement is in no tab). */
export const ANNOUNCEMENT_STATES = ["scheduled", "live", "ended"] as const;
export type AnnouncementState = (typeof ANNOUNCEMENT_STATES)[number];
export const ANNOUNCEMENT_AUDIENCES = ["all", "plan", "tenant"] as const;
/** At most 20 live and scheduled at once (D31), and `starts_at` is now to one year ahead. */
export const ANNOUNCEMENT_LIVE_MAX = 20;
export const ANNOUNCEMENT_START_MAX_DAYS = 365;
/** `until` of the maintenance banner is at most 7 days ahead (D31). */
export const MAINTENANCE_MAX_DAYS = 7;

export const announcementKeys = {
  all: ["admin", "announcements"] as const,
  list: (state: string) => ["admin", "announcements", "list", state] as const,
  reach: (audience: string, plan: string, tenant: string) => ["admin", "announcements", "reach", audience, plan, tenant] as const,
  maintenance: ["admin", "maintenance"] as const,
};

export const announcementsQueryOptions = (state: AnnouncementState | "" = "") =>
  infiniteQueryOptions({
    queryKey: announcementKeys.list(state),
    queryFn: async ({pageParam, signal}) =>
      required(await adminApi.GET("/announcements", {params: {query: {...(state ? {state} : {}), cursor: pageParam, limit: 50}}, signal})),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    retry: shouldRetry,
  });

export function useAnnouncements(state: AnnouncementState | "" = "") {
  return useInfiniteQuery({...announcementsQueryOptions(state), placeholderData: keepPreviousData});
}

/** A count only. The form asks while it is open; an incomplete audience (a plan with no plan chosen) is not asked. */
export function useAnnouncementReach(audience: "all" | "plan" | "tenant", planId: string, tenantId: string, enabled: boolean) {
  return useQuery({
    ...queryOptions({
      queryKey: announcementKeys.reach(audience, planId, tenantId),
      queryFn: async ({signal}) =>
        required(
          await adminApi.GET("/announcements/reach", {
            params: {query: {audience, ...(audience === "plan" ? {plan_id: planId} : {}), ...(audience === "tenant" ? {tenant_id: tenantId} : {})}},
            signal,
          }),
        ),
      retry: shouldRetry,
    }),
    enabled,
  });
}

function useRefreshAnnouncements() {
  const queryClient = useQueryClient();
  return () => {
    void queryClient.invalidateQueries({queryKey: announcementKeys.all});
  };
}

export function useCreateAnnouncement() {
  const refresh = useRefreshAnnouncements();
  return useMutation({mutationFn: async (body: AnnouncementWrite) => required(await adminApi.POST("/announcements", {body})), onSuccess: refresh});
}

export function useUpdateAnnouncement() {
  const refresh = useRefreshAnnouncements();
  return useMutation({
    mutationFn: async ({id, ...body}: AnnouncementWrite & {id: string}) => required(await adminApi.PUT("/announcements/{id}", {params: {path: {id}}, body})),
    onSuccess: refresh,
  });
}

export function useCancelAnnouncement() {
  const refresh = useRefreshAnnouncements();
  return useMutation({
    mutationFn: async (id: string) => required(await adminApi.POST("/announcements/{id}:cancel", {params: {path: {id}}})),
    onSuccess: refresh,
  });
}

export const maintenanceQueryOptions = () =>
  queryOptions({
    queryKey: announcementKeys.maintenance,
    queryFn: async ({signal}) => required(await adminApi.GET("/settings/maintenance", {signal})),
    retry: shouldRetry,
  });

export function useMaintenance() {
  return useQuery(maintenanceQueryOptions());
}

export function usePutMaintenance() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: async (body: MaintenanceRequest) => required(await adminApi.PUT("/settings/maintenance", {body})),
    onSuccess: (settings) => {
      queryClient.setQueryData(announcementKeys.maintenance, settings);
    },
  });
}

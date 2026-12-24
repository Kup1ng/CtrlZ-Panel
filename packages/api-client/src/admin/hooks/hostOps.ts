import {queryOptions, useQuery} from "@tanstack/react-query";

import {pollEvery} from "../../activity.ts";
import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";

// p7-admin-ops 9.11 and 10.7. The backup page and the upgrade page, both read only: a restore, an upgrade and a rollback are acts on the server,
// so the pages show the state and the commands to copy.

type S = components["schemas"];
export type BackupView = S["BackupView"];
export type BackupObject = S["BackupObject"];
export type UpgradeView = S["UpgradeView"];
export type UpgradeNode = S["UpgradeNode"];
export type UpgradeRun = S["UpgradeRun"];

/** The poll of a running upgrade (10.7): every 10 seconds while a person is looking. */
export const UPGRADE_POLL_MS = 10_000;

export const hostOpsKeys = {backup: ["admin", "ops", "backup"] as const, upgrade: ["admin", "ops", "upgrade"] as const};

export const backupQueryOptions = () =>
  queryOptions({
    queryKey: hostOpsKeys.backup,
    queryFn: async ({signal}) => required(await adminApi.GET("/ops/backup", {signal})),
    retry: shouldRetry,
  });

export function useBackup() {
  return useQuery(backupQueryOptions());
}

export const upgradeQueryOptions = () =>
  queryOptions({
    queryKey: hostOpsKeys.upgrade,
    queryFn: async ({signal}) => required(await adminApi.GET("/ops/upgrade", {signal})),
    retry: shouldRetry,
  });

export function useUpgrade() {
  return useQuery({
    ...upgradeQueryOptions(),
    // Only a run in flight is polled; every other state is read once and again when the person comes back to the tab.
    refetchInterval: (query) => (query.state.data?.state === "running" ? pollEvery(UPGRADE_POLL_MS)() : false),
  });
}

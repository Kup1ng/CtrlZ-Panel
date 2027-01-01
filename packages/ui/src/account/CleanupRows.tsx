"use client";

import type {Me} from "@ctrlz/api-client/session.ts";
import {toast} from "@heroui/react";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {useRef, useState} from "react";

import {useErrorText} from "../feedback/errorText.ts";
import {MiniSelect, type MiniOption} from "../profiles/rules/MiniSelect.tsx";
import {SettingRow} from "./AccountSection.tsx";
import {accountApi, putCleanup} from "./accountApi.ts";

// Spec P5 8.8 (T-261, T-265): the automatic cleanup of idle clients and idle authorized IPs, two selects, off by default. Each change is
// saved at once. The route replaces both values, so the other one is sent as it is in the cache, and one write runs at a time: a second
// change made before the first answer would be built from the old pair and put the first one back (the rule of the home countries).

export const CLEANUP_DAYS = [30, 60, 90, 180, 365] as const;
const OFF = "off";

type Pair = {client_days: number | null; ip_days: number | null};

export function parseCleanupDays(id: string): number | null {
  const n = Number(id);
  return (CLEANUP_DAYS as readonly number[]).includes(n) ? n : null;
}

export function CleanupRows({cleanup}: {cleanup: Me["tenant"]["cleanup"]}) {
  const t = useTranslations("account");
  const queryClient = useQueryClient();
  const errorText = useErrorText();
  const [pending, setPending] = useState(false);
  const writing = useRef(false);

  const options: MiniOption[] = [
    {id: OFF, label: t("cleanup.off"), textValue: t("cleanup.off")},
    ...CLEANUP_DAYS.map((days) => ({id: String(days), label: t("cleanup.days", {count: days}), textValue: t("cleanup.days", {count: days})})),
  ];

  async function write(next: Pair) {
    if (writing.current) return;
    writing.current = true;
    setPending(true);
    try {
      putCleanup(queryClient, await accountApi.setCleanup(next));
    } catch (error) {
      toast.danger(errorText(error));
    } finally {
      writing.current = false;
      setPending(false);
    }
  }

  const row = (id: "client_days" | "ip_days", key: "clients" | "ips") => (
    <SettingRow
      id={key === "clients" ? "cleanup-clients" : "cleanup-ips"}
      label={t(`cleanup.${key}.label`)}
      description={t(`cleanup.${key}.description`)}
      control={
        <MiniSelect
          label={t(`cleanup.${key}.label`)}
          value={cleanup[id] === null ? OFF : String(cleanup[id])}
          options={options}
          isDisabled={pending}
          className="w-40"
          onChange={(value) => void write({...cleanup, [id]: parseCleanupDays(value)})}
        />
      }
    />
  );

  return (
    <>
      {row("client_days", "clients")}
      {row("ip_days", "ips")}
      <p className="text-muted px-1 text-xs">{t("cleanup.note")}</p>
    </>
  );
}

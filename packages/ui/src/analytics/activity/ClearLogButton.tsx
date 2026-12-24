"use client";

import {Button} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useId, useState} from "react";

import {ClearAnalyticsDialog} from "../../account/ClearAnalyticsDialog.tsx";
import type {ClearTarget} from "./logModel.ts";

// Clear (spec p5-analytics 7.2 and 8.7): the Account page's own dialog, so the confirm text, the reauth window and the toast are the same words
// everywhere. It clears the whole account, or the one Endpoint the filter names; the route cannot clear less, so any other filter or a search
// text disables the button and the line beside it says why. The dialog's success refreshes every `analytics` query, so the list reloads by itself.

export function ClearLogButton({target, endpoint, onCleared}: {target: ClearTarget; /** The named Endpoint, once the list of Endpoints has it. */ endpoint?: {id: string; name: string}; onCleared?: () => void}) {
  const t = useTranslations("analytics");
  const [open, setOpen] = useState(false);
  const reasonId = useId();
  // An Endpoint that the list does not hold (still loading, or gone) cannot be named in the dialog, so it is not cleared from here.
  const ready = target.kind === "account" || (target.kind === "endpoint" && endpoint !== undefined);
  return (
    <>
      <span className="inline-flex flex-wrap items-center gap-2" data-testid="log-clear" data-target={target.kind}>
        <Button size="sm" variant="tertiary" isDisabled={!ready} aria-describedby={ready ? undefined : reasonId} onPress={() => setOpen(true)} data-testid="log-clear-button">
          {t("log.clear.button")}
        </Button>
        {ready ? null : (
          <span id={reasonId} className="text-muted max-w-64 text-xs" data-testid="log-clear-reason">
            {/* Other filters are the person's to remove; a missing Endpoint name is not, so the two get different lines. */}
            {target.kind === "endpoint" ? t("log.clear.endpointUnknown") : t("log.clear.blocked")}
          </span>
        )}
      </span>
      {open ? <ClearAnalyticsDialog endpoint={target.kind === "endpoint" ? endpoint : undefined} onClose={() => setOpen(false)} onCleared={onCleared} /> : null}
    </>
  );
}

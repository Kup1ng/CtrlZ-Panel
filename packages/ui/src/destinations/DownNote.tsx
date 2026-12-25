"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import type {ReactNode} from "react";

// The line beside a rule whose Redirect goes through a location (p4b-proxy 6.5 item 11): what closes while that location is down. A line and not
// an Alert: it states how the setting behaves and nothing is wrong now.
export function DownNote({children, testId}: {children: ReactNode; testId: string}) {
  return (
    <p className="text-muted flex items-start gap-1.5 text-xs" data-testid={testId}>
      <Icon name="info" className="mt-0.5 size-3.5 shrink-0" />
      <span>{children}</span>
    </p>
  );
}

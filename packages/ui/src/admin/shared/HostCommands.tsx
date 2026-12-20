"use client";

import {useTranslations} from "next-intl";

import {TechCopyRow} from "../../data/TechCopyRow.tsx";
import {NodeCard} from "../nodes/NodeCard.tsx";

// The commands of a read-only host page (the backup and the upgrade): a restore, an upgrade and a rollback are acts on the server as root, so the page gives the line to
// copy and does not run it (p7-admin-ops 9.11, 10.7). Each row is named by its number, so a page with three of them has three different Copy buttons.

export function HostCommands({commands, testId}: {commands: readonly string[]; testId: string}) {
  const t = useTranslations("p7");
  return (
    <NodeCard title={t("host.commands.title")} description={t("host.commands.text")} testId={testId}>
      {commands.length === 0 ? (
        <p className="text-muted text-sm">{t("host.commands.none")}</p>
      ) : (
        <ul className="flex flex-col gap-3">
          {commands.map((command, i) => (
            <li key={command}>
              <TechCopyRow label={t("host.commands.label", {n: i + 1})} value={command} />
            </li>
          ))}
        </ul>
      )}
    </NodeCard>
  );
}

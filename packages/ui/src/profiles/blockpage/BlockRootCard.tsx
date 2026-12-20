"use client";

import {blockRootFilePath, useBlockRoot} from "@ctrlz/api-client/hooks/blockPage.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, buttonVariants, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";

// The account's root certificate (P4b 10.3, 14.2): its fingerprint, the download for each system, the guide, and the warning to install it only
// from here. The hub makes the certificate a few seconds after the first page row, so "not ready" is a state with a text, not a failure, and
// the query asks again by itself. The files are links to the API (a GET with the session cookie), so the browser saves them; nothing is
// built in the page, and nothing leaves the origin.

const FORMATS = ["crt", "pem", "mobileconfig"] as const;

/** The fingerprint in groups of two hexadecimal digits, as a certificate viewer shows it. */
export function groupedFingerprint(hex: string): string {
  return (hex.match(/.{1,2}/g) ?? []).join(":").toUpperCase();
}

export function BlockRootCard({enabled = true}: {enabled?: boolean}) {
  const t = useTranslations("rules");
  const format = useAppFormat();
  const root = useBlockRoot({enabled});
  return (
    <section aria-labelledby="block-root-title" data-testid="block-root" className="border-separator flex flex-col gap-3 rounded-(--radius-box) border p-4">
      <div className="flex flex-col gap-1">
        <h4 id="block-root-title" className="text-foreground text-sm font-medium">
          {t("options.blockRoot.title")}
        </h4>
        <p className="text-muted text-xs">{t("options.blockRoot.text")}</p>
      </div>
      {root.isPending ? (
        <Skeleton role="status" aria-label={t("options.loading")} className="h-16 w-full rounded-(--radius-field)" />
      ) : root.isError && hasCode(root.error, "not_ready") ? (
        <div role="status" data-testid="block-root-preparing" className="flex flex-col gap-0.5">
          <p className="text-foreground text-sm">{t("options.blockRoot.preparing")}</p>
          <p className="text-muted text-xs">{t("options.blockRoot.preparingText")}</p>
        </div>
      ) : root.isError ? (
        <SectionError error={root.error} onRetry={() => void root.refetch()} />
      ) : (
        <>
          <dl className="flex flex-col gap-1 text-xs">
            <dt className="text-muted">{t("options.blockRoot.fingerprint")}</dt>
            <dd>
              <Tech className="text-foreground text-xs break-all" data-testid="block-root-fingerprint">
                {groupedFingerprint(root.data.fingerprint)}
              </Tech>
            </dd>
            <dd className="text-muted">{t("options.blockRoot.validUntil", {date: format.date(root.data.not_after)})}</dd>
          </dl>
          <div className="flex flex-col gap-2">
            <p className="text-muted text-xs">{t("options.blockRoot.downloads")}</p>
            <div className="flex flex-wrap gap-2">
              {FORMATS.map((f) => (
                <a
                  key={f}
                  href={blockRootFilePath(f)}
                  download
                  rel="noopener"
                  className={buttonVariants({variant: "secondary", size: "sm"})}
                  data-testid={`block-root-${f}`}
                >
                  <Icon name="download" className="size-4" />
                  {t(`options.blockRoot.${f}`)}
                </a>
              ))}
            </div>
          </div>
        </>
      )}
      <Alert status="warning" data-testid="block-root-warning">
        <Alert.Indicator />
        <Alert.Content>
          <Alert.Description>{t("options.blockRoot.warn")}</Alert.Description>
        </Alert.Content>
      </Alert>
      <Link href="/docs/certificate" className={buttonVariants({variant: "ghost", size: "sm"}) + " self-start"} data-testid="block-root-guide">
        <Icon name="help" className="size-4" />
        {t("options.blockRoot.guide")}
      </Link>
    </section>
  );
}

"use client";

import {blockRootFilePath, useBlockRoot, useEnsureBlockRoot} from "@ctrlz/api-client/hooks/blockPage.ts";
import {hasCode} from "@ctrlz/api-client/errors.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, buttonVariants, Disclosure, Skeleton} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useEffect, useRef, useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {SectionError} from "../../feedback/SectionError.tsx";

// The account's root certificate (P4b 10.3, 14.2, 6.5): its fingerprint, the download for each system, the two guides, and the warning to
// install it only from here. It is a section of its own on Profile Options and not part of the Branded choice, because the root also lets a
// device show on HTTPS the page that says a location is down, which a profile gets with a Redirect and no Branded at all.
//
// The section is closed until the person opens it (a Branded profile opens it by itself), so a visit to the options asks for nothing. An
// account with no root yet answers `not_ready`: the section then asks for one, once, and the query looks again until the hub has made it.
// The files are links to the API (a GET with the session cookie), so the browser saves them; nothing is built in the page, and nothing
// leaves the origin.

const FORMATS = ["crt", "pem", "mobileconfig"] as const;

/** The fingerprint in groups of two hexadecimal digits, as a certificate viewer shows it. */
export function groupedFingerprint(hex: string): string {
  return (hex.match(/.{1,2}/g) ?? []).join(":").toUpperCase();
}

export function BlockRootCard({openByDefault = false}: {openByDefault?: boolean}) {
  const t = useTranslations("rules");
  const format = useAppFormat();
  // Null until the person presses: the stored block mode decides until then, and it can arrive or change after the section is drawn.
  const [pressed, setPressed] = useState<boolean | null>(null);
  const open = pressed ?? openByDefault;
  const root = useBlockRoot({enabled: open});
  const {mutate: ensure, isError: ensureFailed, error: ensureError} = useEnsureBlockRoot();
  const missing = open && root.isError && hasCode(root.error, "not_ready");
  // The query drops back to pending at each look, so without this every ten seconds would ask for the root again.
  const asked = useRef(false);
  useEffect(() => {
    if (!missing || asked.current) return;
    asked.current = true;
    ensure();
  }, [missing, ensure]);

  return (
    <section aria-labelledby="block-root-title" data-testid="block-root" className="bg-surface rounded-(--radius-box) px-4 py-3 shadow-surface">
      <Disclosure isExpanded={open} onExpandedChange={setPressed}>
        <Disclosure.Heading>
          <Button slot="trigger" variant="ghost" id="block-root-title" className="-mx-2 h-auto min-h-11 w-[calc(100%+1rem)] justify-start gap-3 px-2 py-1">
            <span aria-hidden="true" className="tile-11 bg-default text-foreground grid size-11 shrink-0 place-items-center text-xl">
              <Icon name="shield" />
            </span>
            <span className="min-w-0 flex-1 text-start text-sm font-medium whitespace-normal">{t("options.blockRoot.title")}</span>
            <Disclosure.Indicator />
          </Button>
        </Disclosure.Heading>
        <p className="text-muted pt-1 text-xs" data-testid="block-root-reason">
          {t("options.blockRoot.reason")}
        </p>
        <Disclosure.Content>
          <Disclosure.Body className="flex flex-col gap-3 px-0 pt-3 pb-1">
            <p className="text-muted text-xs">{t("options.blockRoot.text")}</p>
            <p className="text-muted text-xs" data-testid="block-root-without">
              {t("options.blockRoot.without")}{" "}
              <Link href="/docs/guide/locations-and-redirect#what-a-visitor-sees" className="text-foreground underline underline-offset-2">
                {t("options.blockRoot.visitor")}
              </Link>
            </p>
            {ensureFailed && missing ? (
              <SectionError error={ensureError} onRetry={() => ensure()} />
            ) : root.isPending ? (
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
          </Disclosure.Body>
        </Disclosure.Content>
      </Disclosure>
    </section>
  );
}

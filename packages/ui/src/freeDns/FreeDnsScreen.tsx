"use client";

import {freeDnsQuery, type PublicFreeDns} from "@ctrlz/api-client/hooks/freeDns.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Logo} from "@ctrlz/icons/generated/brand/Logo.tsx";
import {Accordion, Button, Card, Skeleton} from "@heroui/react";
import {useQuery} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import type {ReactNode} from "react";

import {AuthCorner} from "../auth/AuthCorner.tsx";
import {TechCopyRow} from "../data/TechCopyRow.tsx";
import {SectionEmpty} from "../feedback/SectionEmpty.tsx";

// /free-dns (p7 11.7, Plan T-558): the page of the pair of addresses that anyone may use, with no shell, no session and no cookie but the language and
// the theme. One client component reads `GET /public/free-dns` on load and on focus and nothing else: the server of this app never calls the API, so
// no build and no page file holds an address, and the answer is the visitor's own, from the visitor's own network.
//
// The states are those of the spec's table. The read keeps the last good answer of this tab for five minutes when the route fails (readFreeDns in
// the api client), so a 429 or a dropped connection does not blank a page that was showing the addresses. After that, or with no answer at all, the page
// says the state could not be read, and shows neither an address nor "on" nor "off": a guess would send a visitor to an address that may have been
// turned off, or away from one that works.
//
// D82 as built: the free addresses are their own pair, so a query to them is never an Endpoint's, whatever network an account has linked. Spec 11.7 was
// written before that and said the opposite; the text here says what the nodes do.

const PLATFORMS = ["windows", "mac", "ios", "android", "linux", "router"] as const;
const STEPS = ["s1", "s2", "s3", "s4"] as const;

export type FreeDnsView =
  | {kind: "loading"}
  | {kind: "failed"}
  | {kind: "off"}
  | {kind: "notReady"}
  | {kind: "on"; dns1: string; dns2?: string};

/**
 * What the page shows for an answer. With only a fallback address (the main node is not active) that one is DNS 1: a device is told one address and
 * nothing is promised about a second.
 */
export function viewOf(state: {pending: boolean; failed: boolean; data?: PublicFreeDns}): FreeDnsView {
  if (state.failed) return {kind: "failed"};
  if (state.pending || !state.data) return {kind: "loading"};
  if (!state.data.enabled) return {kind: "off"};
  const addresses = [state.data.primary_free_ip, state.data.fallback_free_ip].filter((a): a is string => typeof a === "string" && a !== "");
  if (addresses.length === 0) return {kind: "notReady"};
  return {kind: "on", dns1: addresses[0]!, ...(addresses[1] ? {dns2: addresses[1]} : {})};
}

export function FreeDnsScreen() {
  const t = useTranslations("docs");
  const c = useTranslations("common");
  // `always` makes a return to the tab read again even inside the 30 seconds the shared query otherwise waits.
  const query = useQuery({...freeDnsQuery(), refetchOnWindowFocus: "always"});
  const view = viewOf({pending: query.isPending, failed: query.isError, data: query.data});

  return (
    <main data-screen="free-dns" id="main-content" tabIndex={-1} className="mx-auto flex min-h-dvh w-full max-w-2xl flex-col gap-5 px-4 pt-4 pb-12 outline-none">
      <div className="flex items-center justify-between gap-3">
        <div className="flex items-center gap-2">
          <Logo aria-hidden className="size-8" />
          <span className="text-base font-semibold">{c("appName")}</span>
        </div>
        <AuthCorner />
      </div>

      <header className="flex flex-col gap-1">
        <h1 className="text-2xl leading-8 font-semibold">{t("freeDns.title")}</h1>
        <p className="text-muted text-sm">{t("freeDns.subtitle")}</p>
      </header>

      {view.kind === "loading" ? (
        <div role="status" aria-busy="true" className="flex flex-col gap-3" data-testid="free-dns-loading">
          <span className="sr-only">{t("freeDns.loading")}</span>
          <Skeleton aria-hidden className="h-24 w-full rounded-(--radius-box)" />
          <Skeleton aria-hidden className="h-24 w-full rounded-(--radius-box)" />
        </div>
      ) : null}

      {view.kind === "failed" ? (
        <Card className="p-4" data-testid="free-dns-failed">
          <SectionEmpty
            size="md"
            icon="warning"
            title={t("freeDns.states.failed.title")}
            description={t("freeDns.states.failed.text")}
            action={
              <Button variant="secondary" isPending={query.isFetching} onPress={() => void query.refetch()}>
                {t("freeDns.states.failed.retry")}
              </Button>
            }
          />
        </Card>
      ) : null}

      {view.kind === "off" ? (
        <Card className="p-4" data-testid="free-dns-off">
          <SectionEmpty size="md" icon="info" title={t("freeDns.states.off.title")} description={t("freeDns.states.off.text")} />
        </Card>
      ) : null}

      {view.kind === "notReady" ? (
        <Card className="p-4" data-testid="free-dns-not-ready">
          <SectionEmpty size="md" icon="info" title={t("freeDns.states.notReady.title")} description={t("freeDns.states.notReady.text")} />
        </Card>
      ) : null}

      {view.kind === "on" ? (
        <Card className="gap-4 p-4" data-testid="free-dns-addresses">
          <h2 className="text-base font-semibold">{t("freeDns.addresses.title")}</h2>
          <TechCopyRow label={t("freeDns.addresses.dns1")} value={view.dns1} hint={view.dns2 ? t("freeDns.addresses.main") : undefined} />
          {view.dns2 ? <TechCopyRow label={t("freeDns.addresses.dns2")} value={view.dns2} hint={t("freeDns.addresses.fallback")} /> : <p className="text-muted text-xs">{t("freeDns.addresses.onlyOne")}</p>}
        </Card>
      ) : null}

      {/* What it is and how it differs stay on the page whatever the switch says, but only once the switch is known: a page that cannot tell whether
          the service is on must not describe it. */}
      {view.kind === "on" || view.kind === "off" || view.kind === "notReady" ? (
        <>
          <Section title={t("freeDns.what.title")}>
            <ul className="flex list-disc flex-col gap-1.5 ps-5 text-sm">
              <li>{t("freeDns.what.plain")}</li>
              <li>{t("freeDns.what.none")}</li>
              <li>{t("freeDns.what.account")}</li>
            </ul>
            <p className="text-muted text-sm">{t("freeDns.what.privacy")}</p>
          </Section>

          <Section title={t("freeDns.difference.title")}>
            <p className="text-sm">{t("freeDns.difference.text")}</p>
            <p className="text-muted text-sm">
              {t("freeDns.account.text")}{" "}
              <Link href="/login" className="text-foreground font-medium underline underline-offset-2">
                {t("freeDns.account.signIn")}
              </Link>
            </p>
          </Section>
        </>
      ) : null}

      {view.kind === "on" ? (
        <Section title={t("freeDns.steps.title")}>
          <p className="text-muted text-xs">{t("freeDns.steps.hint")}</p>
          <Accordion className="w-full" aria-label={t("freeDns.steps.title")}>
            {PLATFORMS.map((platform) => (
              <Accordion.Item key={platform} id={platform}>
                <Accordion.Heading>
                  <Accordion.Trigger>
                    <span className="flex-1 text-start text-sm font-medium">{t(`freeDns.steps.${platform}.name`)}</span>
                    <Accordion.Indicator />
                  </Accordion.Trigger>
                </Accordion.Heading>
                <Accordion.Panel>
                  <Accordion.Body>
                    <ol className="flex list-decimal flex-col gap-1.5 ps-5 text-sm" data-platform={platform}>
                      {STEPS.map((step) => (
                        <li key={step}>{t(`freeDns.steps.${platform}.${step}`)}</li>
                      ))}
                    </ol>
                  </Accordion.Body>
                </Accordion.Panel>
              </Accordion.Item>
            ))}
          </Accordion>
        </Section>
      ) : null}
    </main>
  );
}

function Section({title, children}: {title: string; children: ReactNode}) {
  return (
    <section className="flex flex-col gap-2">
      <h2 className="text-base font-semibold">{title}</h2>
      {children}
    </section>
  );
}

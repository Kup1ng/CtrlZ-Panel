"use client";

import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {buttonVariants} from "@heroui/react";
import {useLocale, useTranslations} from "next-intl";

import {Tech} from "../../data/Tech.tsx";
import {PageHeader} from "../../shell/PageHeader.tsx";

// T-561, T-546. The page the Nodes page links to. It holds the steps that happen outside the panel, as the shared contract writes them
// (8a.4, Addresses given up; 5.2a, 8a.9): retiring a node, moving it to a new address, and the free DNS cases. It is the in-app copy of docs/runbooks/p4-nodes.md of the Panel repository, kept here so that the link never leaves the origin; the
// file has the same steps in the same order with more detail, and runbookDoc.test.ts fails when the step counts differ. The compromise runbook (SC 8a.9, eight steps) is the first section, because the hold note and
// the revoke dialog of a node link to it. The banner of a `host_filter` alert links to the section `#host-filter`.

const RETIRE = ["replace", "parent", "remove", "giveBack"] as const;
const COMPROMISE = ["revoke", "replace", "stop", "keys", "transparency", "caa", "registrar", "remove"] as const;
const FREE = ["listed", "resolver", "interface"] as const;
const MOVE = ["host", "bind", "wait", "swap", "advertised", "giveBack"] as const;
// p6-ops 7.5. The commands are here and not in the messages: they are typed as written in both languages, and each is drawn
// left to right on its own line. The file docs/runbooks/p4-nodes.md has the same ones (runbookDoc.test.ts).
const HOST_FILTER = [
  {step: "journal", commands: ["sudo journalctl -u ctrlz-agent | grep host_filter_", "sudo nft -j -t list ruleset"]},
  {step: "list", commands: ["sudo nft list ruleset"]},
  {step: "remove", commands: ["sudo ufw disable", "sudo nft -a list ruleset", "sudo nft delete rule FAMILY TABLE CHAIN handle NUMBER", "sudo nft chain FAMILY TABLE CHAIN '{ policy accept; }'"]},
  {step: "provider", commands: []},
  {step: "wait", commands: []},
] as const;
// The words of `nft`, of the journal and of the usual foreign rules that a step names inside its sentence. They are here
// and not in the messages because they are written the same in both languages. The ports and the journal codes are the
// Node's (internal/agent/hostcheck and internal/agent/alert); internal/lint holds them against a copy of its codes.
const NFT_TERMS = {clear: "alert_clear", found: "host_filter_found", unread: "host_filter_unread", hooks: "ingress, prerouting, input, output", words: "drop, reject, queue, limit, meter, quota", xt: "xt", nat: "nat", own: "inet ctrlz_agent", inbound: "ingress, prerouting, input", output: "output", ports: "53, 80, 443, 853, 5300, 9444, 20000-20255", replies: "10240-41999", floor: "10240", clock: "123, 4460", ban: "fail2ban", invalid: "ct state invalid", echo: "echo-request", icmp: "ICMP", icmpsix: "ICMPv6", multicast: "ff00::/8", cloud: "169.254.0.0/16", platform: "168.63.129.16", loopback: "127.0.0.0/8", xtmatch: "xt match", xtmatches: "conntrack, icmp, multiport", banaction: "banaction = nftables", unjudged: "postrouting, netdev egress", redirects: "dnat, redirect, tproxy"};

export function RunbookPage() {
  const t = useTranslations("nodes");
  // The numbers of a list are the page's own digits: Persian in fa (the marker is drawn by the browser, so the style says it).
  const numbering = useLocale() === "fa" ? "persian" : "decimal";
  return (
    <>
      <PageHeader icon="runbook" title={t("pages.runbook.title")} subtitle={t("pages.runbook.subtitle")} />
      <div className="flex max-w-3xl flex-col gap-8" data-testid="runbook">
        <section id="compromise" aria-labelledby="runbook-compromise" className="flex scroll-mt-20 flex-col gap-2" data-testid="runbook-compromise">
          <h2 id="runbook-compromise" className="text-base font-medium">
            {t("runbook.compromise.title")}
          </h2>
          <p className="text-sm">{t("runbook.compromise.intro")}</p>
          <p className="text-muted text-sm">{t("runbook.compromise.hold")}</p>
          <ol className="flex list-decimal flex-col gap-2 ps-6 text-sm" style={{listStyleType: numbering}}>
            {COMPROMISE.map((step) => (
              <li key={step}>{t(`runbook.compromise.steps.${step}`)}</li>
            ))}
          </ol>
        </section>
        <section aria-labelledby="runbook-retire" className="flex flex-col gap-2">
          <h2 id="runbook-retire" className="text-base font-medium">
            {t("runbook.retire.title")}
          </h2>
          <ol className="flex list-decimal flex-col gap-2 ps-6 text-sm" style={{listStyleType: numbering}}>
            {RETIRE.map((step) => (
              <li key={step}>{t(`runbook.retire.steps.${step}`)}</li>
            ))}
          </ol>
        </section>
        <section aria-labelledby="runbook-move" className="flex flex-col gap-2">
          <h2 id="runbook-move" className="text-base font-medium">
            {t("runbook.move.title")}
          </h2>
          <p className="text-sm">{t("runbook.move.intro")}</p>
          <ol className="flex list-decimal flex-col gap-2 ps-6 text-sm" style={{listStyleType: numbering}}>
            {MOVE.map((step) => (
              <li key={step}>{t(`runbook.move.steps.${step}`)}</li>
            ))}
          </ol>
        </section>
        <section aria-labelledby="runbook-free" className="flex flex-col gap-2">
          <h2 id="runbook-free" className="text-base font-medium">
            {t("runbook.free.title")}
          </h2>
          <ul className="flex list-disc flex-col gap-2 ps-6 text-sm">
            {FREE.map((step) => (
              <li key={step}>{t(`runbook.free.steps.${step}`)}</li>
            ))}
          </ul>
        </section>
        <section id="host-filter" aria-labelledby="runbook-host-filter" className="flex scroll-mt-20 flex-col gap-2" data-testid="runbook-host-filter">
          <h2 id="runbook-host-filter" className="text-base font-medium">
            {t("runbook.hostFilter.title")}
          </h2>
          <p className="text-sm">{t("runbook.hostFilter.intro")}</p>
          <ol className="flex list-decimal flex-col gap-2 ps-6 text-sm" style={{listStyleType: numbering}}>
            {HOST_FILTER.map(({step, commands}) => (
              <li key={step}>
                {t.rich(`runbook.hostFilter.steps.${step}`, {...NFT_TERMS, tech: (chunks) => <Tech>{chunks}</Tech>})}
                {commands.map((command) => (
                  <span key={command} className="mt-1 block [overflow-wrap:anywhere]">
                    <Tech>{command}</Tech>
                  </span>
                ))}
              </li>
            ))}
          </ol>
        </section>
        <section aria-labelledby="runbook-outside" className="flex flex-col gap-2">
          <h2 id="runbook-outside" className="text-base font-medium">
            {t("runbook.outside.title")}
          </h2>
          <p className="text-sm">{t("runbook.outside.text")}</p>
          <p className="text-sm">{t.rich("runbook.outside.unjudged", {...NFT_TERMS, tech: (chunks) => <Tech>{chunks}</Tech>})}</p>
        </section>
        <Link href="/nodes" className={buttonVariants({variant: "secondary", size: "sm"})}>
          <Icon name="chevron" className="size-4 rotate-180 rtl:rotate-0" />
          {t("runbook.back")}
        </Link>
      </div>
    </>
  );
}

"use client";

import {Button, buttonVariants} from "@heroui/react";
import {Segment} from "@heroui-pro/react";
import type {ResolverView} from "@ctrlz/api-client/hooks/setup.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {useTranslations} from "next-intl";
import {useState, type ReactNode} from "react";

import {WRAPPING_BUTTON} from "../controls/wrappingButton.ts";
import {Tech} from "../data/Tech.tsx";
import {TechCopyRow} from "../data/TechCopyRow.tsx";
import {CopyBlock} from "./CopyBlock.tsx";
import {GeneratorBlock} from "./GeneratorBlock.tsx";
import type {ScriptChange, ScriptText} from "./guide.ts";
import {DOWNLOAD_HREF, DOWNLOAD_NAME, LINUX_GENERATOR, REMOVE_COMMAND, STATUS_COMMAND, downloadCommands, installCommand, type LinuxMode} from "./linuxScript.ts";

// Automatic Setup of Linux (p6-ops 9.9, T-367): fetch the script from this panel and check it, run it, paste the setup code; then what it
// changes, how to see its status and how to take it off. The DoT or DoH choice picks the run command and the code together, so the two
// cannot disagree. The words are content/<language>/linux.json's, the commands linuxScript.ts's.

export function LinuxScriptSetup({text, view, endpointId, client = ""}: {text: ScriptText; view: ResolverView; endpointId: string; client?: string}) {
  const t = useTranslations("setup");
  const [mode, setMode] = useState<LinuxMode>("dot");
  // The address the person reached the panel at is the one their computer downloads from. There is none during a server render.
  const origin = typeof window === "undefined" ? "" : window.location.origin;
  const privateRoot = view.private_root === true;
  const changes = [...text.changes.items, ...(mode === "doh" ? [text.changes.doh] : []), ...(privateRoot ? [text.changes.trustCa] : [])];

  return (
    <div className="flex flex-col gap-4" data-testid="linux-script">
      <div className="flex flex-col gap-1">
        <Segment aria-label={text.protocol} selectedKey={mode} onSelectionChange={(key) => setMode(key === "doh" ? "doh" : "dot")} size="sm" className="self-start">
          <Segment.Item id="dot">{t("resolvers.protocols.dot")}</Segment.Item>
          <Segment.Item id="doh">{t("resolvers.protocols.doh")}</Segment.Item>
        </Segment>
        <p className="text-muted text-xs">{mode === "dot" ? text.dotHint : text.dohHint}</p>
      </div>

      <ol className="flex flex-col gap-4">
        <Step n={1} title={text.download.title}>
          <CopyBlock label={text.download.label} text={downloadCommands(origin)} />
          <p className="text-sm">{text.download.text}</p>
          <p className="text-muted text-xs">{text.download.certificate}</p>
          <a href={DOWNLOAD_HREF} download={DOWNLOAD_NAME} className={buttonVariants({variant: "secondary", size: "sm", className: `${WRAPPING_BUTTON} self-start`})}>
            <Icon name="download" className="size-4" />
            {text.download.link}
          </a>
        </Step>
        <Step n={2} title={text.run.title}>
          <TechCopyRow label={text.run.label} value={installCommand(mode, privateRoot)} />
          <p className="text-sm">{text.run.text}</p>
          <p className="text-muted text-xs" data-testid="linux-trust-ca">
            {privateRoot ? text.run.privateCa : text.run.publicCa}
          </p>
        </Step>
        <Step n={3} title={text.code.title}>
          <p className="text-sm">{text.code.text}</p>
          <p className="text-muted text-xs">{mode === "doh" ? text.code.secretDoh : text.code.secretDot}</p>
          {/* A new key for each mode and client, so a code that was shown does not stay shown as another one. */}
          <SetupCode key={`${mode}/${client}`} endpointId={endpointId} mode={mode} client={client} show={text.code.show} hide={text.code.hide} />
        </Step>
      </ol>

      <section className="flex flex-col gap-2" data-testid="linux-changes">
        <h4 className="text-sm font-medium">{text.changes.title}</h4>
        <ul className="flex list-disc flex-col gap-2 ps-5 text-sm">
          {changes.map((change) => (
            <Change key={change.text} change={change} />
          ))}
        </ul>
        <p className="text-muted text-xs">{text.changes.note}</p>
      </section>

      <section className="flex flex-col gap-2" data-testid="linux-status">
        <h4 className="text-sm font-medium">{text.status.title}</h4>
        <TechCopyRow label={text.status.statusLabel} value={STATUS_COMMAND} hint={text.status.statusText} />
        <TechCopyRow label={text.status.removeLabel} value={REMOVE_COMMAND} hint={text.status.removeText} />
      </section>
    </div>
  );
}

/** A numbered step, drawn as the wizard draws its own: the list gives a reader the number, the dot gives it to the eye. */
function Step({n, title, children}: {n: number; title: string; children: ReactNode}) {
  const format = useAppFormat();
  return (
    <li className="flex flex-col gap-2">
      <h4 className="flex items-start gap-2 text-sm font-medium">
        <span className="bg-accent text-accent-foreground flex size-6 shrink-0 items-center justify-center rounded-full text-xs" aria-hidden="true">
          {format.number(n)}
        </span>
        <span>{title}</span>
      </h4>
      {children}
    </li>
  );
}

function Change({change}: {change: ScriptChange}) {
  return (
    <li>
      {change.text}
      {change.files?.map((file) => (
        <Tech key={file} className="text-muted block text-xs [overflow-wrap:anywhere]">
          {file}
        </Tech>
      ))}
    </li>
  );
}

/**
 * The setup code, a secret of the Endpoint: not asked for from the API, and so in no cache and no page, until the person asks to see it.
 * Its copy is a one-time secret (GeneratorBlock), wiped from the clipboard when the dialog closes.
 */
function SetupCode({endpointId, mode, client, show, hide}: {endpointId: string; mode: LinuxMode; client: string; show: string; hide: string}) {
  const [shown, setShown] = useState(false);
  return (
    <div className="flex flex-col gap-2" data-testid="linux-code">
      {/* One button that stays, so the focus is not lost when the code appears under it. */}
      <Button size="sm" variant="secondary" className="self-start" onPress={() => setShown((value) => !value)}>
        <Icon name="key" className="size-4" />
        {shown ? hide : show}
      </Button>
      {shown ? <GeneratorBlock endpointId={endpointId} generator={LINUX_GENERATOR[mode]} client={client} /> : null}
    </div>
  );
}

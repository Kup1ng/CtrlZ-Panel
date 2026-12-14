"use client";

import {GEOIP_KINDS, useCatalogGeoip, useGeoipLookup, type GeoipFile, type GeoipLookup} from "@ctrlz/api-client/admin/hooks/catalog.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Button, Input, Label, TextField} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {useErrorText} from "../../feedback/errorText.ts";
import {stripInvisible} from "../../forms/invisible.ts";
import {sizeParts} from "../updates/opsParts.ts";
import {Block, EmptyBox, Fact, QueryStates, StateChip, Surface} from "./CatalogChrome.tsx";

// p6-catalog 16.1, tab "GeoIP" (10.1, 15.1): the files of the three kinds with their version, build date, size and whether they are in use, the next
// time the class will try, and a form that looks one address up in the files in use. The lookup changes nothing, so it needs no fresh code. The files
// are DB-IP Lite: its terms ask for a credit on a page that shows a result, and the credit is written here as text.

export function GeoipTab() {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  const query = useCatalogGeoip();
  const files = query.data?.files ?? [];
  // The file in use is the one shown for a kind: a newer file that is not active yet (a build waiting for the nodes) may be listed before it (15.1).
  const byKind = GEOIP_KINDS.map((kind) => files.find((f) => f.kind === kind && f.active) ?? files.find((f) => f.kind === kind) ?? null);
  const next = query.data ? (
    <p className="text-muted text-sm" data-testid="geoip-next">
      {query.data.next_try_at ? t("geoip.next", {when: format.relative(query.data.next_try_at)}) : t("geoip.nextNone")}
    </p>
  ) : null;
  return (
    <div className="flex flex-col gap-8" data-testid="catalog-geoip">
      <Block id="files" title={t("geoip.title")} text={t("geoip.text")}>
        <QueryStates query={query} loadingLabel={t("geoip.loading")} rows={3} height="h-16" />
        {query.data && files.length === 0 ? (
          <>
            <EmptyBox testId="geoip-empty" title={t("geoip.empty.title")} text={t("geoip.empty.text")} icon="globe" />
            {/* With no file yet the next try is the one thing the admin wants to know (16.1). */}
            {next}
          </>
        ) : null}
        {query.data && files.length > 0 ? (
          <Surface>
            <ul className="divide-separator flex flex-col divide-y" data-testid="geoip-files">
              {GEOIP_KINDS.map((kind, i) => (
                <FileRow key={kind} kind={kind} file={byKind[i]!} />
              ))}
            </ul>
            <div className="border-separator border-t p-4">{next}</div>
          </Surface>
        ) : null}
      </Block>
      <Lookup />
    </div>
  );
}

function FileRow({kind, file}: {kind: (typeof GEOIP_KINDS)[number]; file: GeoipFile | null}) {
  const t = useTranslations("catalog");
  const format = useAppFormat();
  if (!file) {
    return (
      <li className="flex flex-wrap items-center justify-between gap-3 p-4" data-testid={`geoip-file-${kind}`} data-active="missing">
        <span className="font-medium">{t(`geoip.kinds.${kind}`)}</span>
        <StateChip color="warning" icon="warning" label={t("geoip.missing")} />
      </li>
    );
  }
  // The size is the open file's: a file that is not active or not open has none (15.1 as built by A1, item 5).
  const size = file.size_bytes === undefined ? null : sizeParts(file.size_bytes);
  return (
    <li className="grid gap-3 p-4 lg:grid-cols-[minmax(0,12rem)_minmax(0,1fr)_auto]" data-testid={`geoip-file-${kind}`} data-active={file.active ? "yes" : "no"}>
      <span className="font-medium">{t(`geoip.kinds.${kind}`)}</span>
      <dl className="grid gap-x-6 gap-y-2 sm:grid-cols-3">
        <Fact label={t("geoip.version")}>
          <Tech>{file.version}</Tech>
        </Fact>
        <Fact label={t("geoip.built")}>{format.date(file.built_at)}</Fact>
        <Fact label={t("geoip.size")}>
          {size ? (
            <Tech>
              {format.number(size.value, {maximumFractionDigits: 1})} {size.unit}
            </Tech>
          ) : (
            <span className="text-muted">{t("geoip.sizeUnknown")}</span>
          )}
        </Fact>
      </dl>
      <StateChip color={file.active ? "success" : "default"} icon={file.active ? "check" : "info"} label={file.active ? t("geoip.active") : t("geoip.inactive")} />
    </li>
  );
}

function Lookup() {
  const t = useTranslations("catalog");
  const errorText = useErrorText();
  const lookup = useGeoipLookup();
  const [addr, setAddr] = useState("");
  const [result, setResult] = useState<GeoipLookup | null>(null);
  const clean = stripInvisible(addr).trim();

  async function run() {
    if (clean === "") return;
    setResult(null);
    try {
      setResult(await lookup.mutateAsync(clean));
    } catch {
      // The error is on the mutation, and the form shows it in words.
    }
  }

  return (
    <Block id="lookup" title={t("geoip.lookup.title")} text={t("geoip.lookup.text")}>
      <Surface className="flex flex-col gap-4 p-5">
        <form
          className="flex items-end gap-2"
          noValidate
          onSubmit={(e) => {
            e.preventDefault();
            void run();
          }}
          data-testid="geoip-lookup"
        >
          <TextField name="addr" variant="secondary" fullWidth autoComplete="off" value={addr} onChange={setAddr}>
            <Label>{t("geoip.lookup.label")}</Label>
            <Input dir="ltr" placeholder="203.0.113.9" />
          </TextField>
          <Button type="submit" variant="secondary" isPending={lookup.isPending} isDisabled={clean === ""} data-testid="geoip-lookup-submit">
            {t("geoip.lookup.submit")}
          </Button>
        </form>
        {lookup.isError ? (
          <p role="alert" className="text-sm text-(--danger-text)" data-testid="geoip-lookup-error">
            {errorText(lookup.error)}
          </p>
        ) : null}
        {result ? (
          <dl className="grid gap-x-6 gap-y-3 sm:grid-cols-2 lg:grid-cols-4" data-testid="geoip-result">
            <Fact label={t("geoip.lookup.address")}>
              <Tech>{result.addr}</Tech>
            </Fact>
            <Fact label={t("geoip.lookup.country")}>{result.country ? <Tech>{result.country}</Tech> : <span className="text-muted">{t("geoip.lookup.unknown")}</span>}</Fact>
            <Fact label={t("geoip.lookup.city")}>{result.city ?? <span className="text-muted">{t("geoip.lookup.unknown")}</span>}</Fact>
            <Fact label={t("geoip.lookup.network")}>
              {result.network ? (
                <span dir="auto">
                  {result.network} {result.asn !== undefined ? <Tech className="text-muted text-xs">AS{result.asn}</Tech> : null}
                </span>
              ) : (
                <span className="text-muted">{t("geoip.lookup.unknown")}</span>
              )}
            </Fact>
          </dl>
        ) : null}
        <p className="text-muted text-xs">{t("geoip.credit", {name: "DB-IP"})}</p>
      </Surface>
    </Block>
  );
}

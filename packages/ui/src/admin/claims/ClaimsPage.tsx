"use client";

import {
  SUSPEND_BATCH_MAX,
  useApproveClaim,
  useIpClaims,
  useLiftClaim,
  useSuspendClaims,
  useUnapproveClaim,
  type AdminIpClaim,
  type ClaimView,
  type SuspendIpClaimsResult,
} from "@ctrlz/api-client/admin/hooks/claims.ts";
import {useAppFormat} from "@ctrlz/i18n/format.ts";
import {Link} from "@ctrlz/i18n/navigation.ts";
import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Alert, Button, Checkbox, Chip, Description, Input, Label, Tabs, TextField} from "@heroui/react";
import type {DataGridColumn} from "@heroui-pro/react";
import {useSearchParams} from "next/navigation";
import {useTranslations} from "next-intl";
import {useState} from "react";

import {Tech} from "../../data/Tech.tsx";
import {urlWith} from "../../dialog/useUrlDialog.ts";
import {stripInvisible} from "../../forms/invisible.ts";
import {PageHeader} from "../../shell/PageHeader.tsx";
import {gridState, PagedGrid} from "../shared/PagedGrid.tsx";
import {ReasonAction} from "../shared/ReasonAction.tsx";
import {canApprove, canLift, canSuspend, canUnapprove, outcomeCounts, toggleSelected} from "./claimParts.ts";

// p7-admin-ops 6: the claims wider than a single address that wait for a person, and the suspended ones. Approving proves nothing (the user still takes the claim with
// evidence); a suspension is one transaction for each claim, so the answer says which were suspended; a lift goes back to `pending_proof`, never to `active`. Each act is a
// `ReasonAction` (a reason, a note, the fresh code). The tenant search takes the id the user page links with (`?tenant=`), and a text that is not an id is not sent.

const TABS = ["waiting", "suspended", "all"] as const satisfies readonly ClaimView[];
type Tab = (typeof TABS)[number];
const tabOf = (value: string | null): Tab => (value === "suspended" || value === "all" ? value : "waiting");
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

type Act = {kind: "approve" | "unapprove" | "lift"; claim: AdminIpClaim} | {kind: "suspend"};

const keyOf = (c: Pick<AdminIpClaim, "tenant_id" | "id">) => `${c.tenant_id}:${c.id}`;

export function ClaimsPage() {
  const t = useTranslations("p7");
  const format = useAppFormat();
  const params = useSearchParams();
  const tab = tabOf(params.get("tab"));
  const tenant = params.get("tenant") ?? "";
  const [typed, setTyped] = useState(tenant);
  const sendable = typed === "" || UUID.test(typed);
  const claims = useIpClaims(tab, UUID.test(typed) ? typed : "");
  const grid = gridState(claims);
  const [act, setAct] = useState<Act | null>(null);
  const [selected, setSelected] = useState<ReadonlySet<string>>(new Set());
  const [result, setResult] = useState<SuspendIpClaimsResult | null>(null);

  const rows = grid.rows as readonly AdminIpClaim[];
  const selectedClaims = rows.filter((c) => selected.has(keyOf(c)));

  const selectTab = (next: Tab) => {
    setSelected(new Set());
    setResult(null);
    window.history.replaceState(null, "", urlWith(window.location.href, "tab", next === "waiting" ? null : next));
  };

  // Not in useMemo: the compiler memoises it, and it refused to keep a hand-written list that closes over the setters.
  const buildColumns = (): DataGridColumn<AdminIpClaim>[] => {
    const cols: DataGridColumn<AdminIpClaim>[] = [];
    if (tab === "waiting") {
      cols.push({
        id: "select",
        header: <span className="sr-only">{t("claims.columns.select")}</span>,
        width: 52,
        minWidth: 52,
        cell: (c) =>
          canSuspend(c) ? (
            <Checkbox
              aria-label={t("claims.select", {cidr: c.cidr})}
              isSelected={selected.has(keyOf(c))}
              onChange={() => setSelected((s) => toggleSelected(s, keyOf(c), SUSPEND_BATCH_MAX))}
              data-testid={`claim-select-${c.id}`}
            >
              {/* The input is drawn by Checkbox.Content: a Checkbox with only a Control has no input, so nothing is focusable or named. */}
              <Checkbox.Content>
                <Checkbox.Control>
                  <Checkbox.Indicator />
                </Checkbox.Control>
              </Checkbox.Content>
            </Checkbox>
          ) : null,
      });
    }
    cols.push(
      {
        id: "tenant",
        isRowHeader: true,
        header: t("claims.columns.tenant"),
        minWidth: 170,
        cell: (c) => (
          <Link href={`/users/${c.tenant_id}`} className="underline underline-offset-2" data-testid={`claim-tenant-${c.id}`}>
            <Tech className="text-sm">{c.tenant_phone_e164}</Tech>
          </Link>
        ),
      },
      {id: "cidr", header: t("claims.columns.cidr"), minWidth: 170, cell: (c) => <Tech className="text-sm">{c.cidr}</Tech>},
      {
        id: "state",
        header: t("claims.columns.state"),
        minWidth: 190,
        cell: (c) => (
          <span className="flex flex-wrap items-center gap-1.5">
            <Chip size="sm" variant="soft" color={c.state === "suspended" ? "danger" : c.state === "active" ? "success" : "default"}>
              <Chip.Label>{t(`claims.state.${c.state}`)}</Chip.Label>
            </Chip>
            {c.approved_by_admin ? (
              <Chip size="sm" variant="soft" color="accent">
                <Chip.Label>{t("claims.approved")}</Chip.Label>
              </Chip>
            ) : null}
            {c.overlaps ? (
              <Chip size="sm" variant="soft" color="warning" data-testid={`claim-overlaps-${c.id}`}>
                <Chip.Label>{t("claims.overlaps")}</Chip.Label>
              </Chip>
            ) : null}
          </span>
        ),
      },
      {id: "source", header: t("claims.columns.source"), minWidth: 110, cell: (c) => <span className="text-sm">{t(`claims.source.${c.source}`)}</span>},
      {
        id: "proven",
        header: t("claims.columns.proven"),
        minWidth: 160,
        cell: (c) => <span className="text-muted text-sm">{c.proven_at ? format.dateTime(c.proven_at) : t("claims.unproven")}</span>,
      },
      {
        id: "actions",
        header: <span className="sr-only">{t("claims.columns.actions")}</span>,
        width: 190,
        minWidth: 190,
        align: "end",
        cell: (c) => (
          <span className="flex flex-wrap justify-end gap-2">
            {canApprove(c) ? (
              <Button size="sm" variant="secondary" aria-label={t("claims.approve.row", {cidr: c.cidr})} onPress={() => setAct({kind: "approve", claim: c})} data-testid={`claim-approve-${c.id}`}>
                {t("claims.approve.action")}
              </Button>
            ) : null}
            {canUnapprove(c) ? (
              <Button size="sm" variant="tertiary" aria-label={t("claims.unapprove.row", {cidr: c.cidr})} onPress={() => setAct({kind: "unapprove", claim: c})} data-testid={`claim-unapprove-${c.id}`}>
                {t("claims.unapprove.action")}
              </Button>
            ) : null}
            {canLift(c) ? (
              <Button size="sm" variant="secondary" aria-label={t("claims.lift.row", {cidr: c.cidr})} onPress={() => setAct({kind: "lift", claim: c})} data-testid={`claim-lift-${c.id}`}>
                <Icon name="unlock" className="size-4" />
                {t("claims.lift.action")}
              </Button>
            ) : null}
          </span>
        ),
      },
    );
    return cols;
  };
  const columns = buildColumns();

  return (
    <>
      <PageHeader icon="shield" title={t("claims.title")} subtitle={t("claims.subtitle")} />
      <Tabs selectedKey={tab} onSelectionChange={(key) => selectTab(key as Tab)} className="w-full">
        <Tabs.ListContainer className="overflow-x-auto">
          <Tabs.List aria-label={t("claims.tabs.label")}>
            {TABS.map((id) => (
              <Tabs.Tab key={id} id={id}>
                {t(`claims.tabs.${id}`)}
                <Tabs.Indicator />
              </Tabs.Tab>
            ))}
          </Tabs.List>
        </Tabs.ListContainer>
        {/* The tab that is selected names a panel (aria-controls), so the one list is the panel of whichever tab is in front: a tab with no panel is an id that points at nothing. */}
        {TABS.map((id) => (
          <Tabs.Panel key={id} id={id}>
            {id === tab ? (
              <>
                <div className="my-4 flex flex-wrap items-end justify-between gap-3">
                  <TextField variant="secondary" name="tenant" value={typed} onChange={(value) => setTyped(stripInvisible(value).trim().slice(0, 36))} isInvalid={!sendable} className="w-full max-w-sm">
                    <Label>{t("claims.tenant.label")}</Label>
                    <Input dir="ltr" autoComplete="off" className="text-start" placeholder={t("claims.tenant.placeholder")} data-testid="claims-tenant" />
                    <Description>{sendable ? t("claims.tenant.hint") : t("claims.tenant.invalid")}</Description>
                  </TextField>
                  {tab === "waiting" ? (
                    <Button variant="danger-soft" isDisabled={selectedClaims.length === 0} onPress={() => setAct({kind: "suspend"})} data-testid="claims-suspend">
                      <Icon name="lock" className="size-4" />
                      {t("claims.suspend.action", {count: selectedClaims.length})}
                    </Button>
                  ) : null}
                </div>
                {selected.size >= SUSPEND_BATCH_MAX ? <p className="text-muted mb-2 text-xs">{t("claims.suspend.max", {max: SUSPEND_BATCH_MAX})}</p> : null}
                {result ? <SuspendResult result={result} onClose={() => setResult(null)} /> : null}
                <PagedGrid
                  {...grid}
                  label={t("claims.gridLabel")}
                  columns={columns}
                  getRowId={keyOf}
                  minWidth="min-w-[60rem]"
                  empty={{icon: "shield", title: t(`claims.empty.${tab}.title`), description: t(`claims.empty.${tab}.text`)}}
                />
              </>
            ) : null}
          </Tabs.Panel>
        ))}
      </Tabs>
      {act ? <ClaimDialog act={act} selected={selectedClaims} onClose={() => setAct(null)} onSuspended={(r) => { setResult(r); setSelected(new Set()); }} /> : null}
    </>
  );
}

function SuspendResult({result, onClose}: {result: SuspendIpClaimsResult; onClose: () => void}) {
  const t = useTranslations("p7");
  const counts = outcomeCounts(result.results);
  const failed = counts.not_found + counts.claim_state;
  return (
    <Alert status={failed > 0 ? "warning" : "success"} className="mb-4" data-testid="suspend-result">
      <Alert.Indicator />
      <Alert.Content>
        <Alert.Title>{t("claims.suspend.result", {done: counts.suspended, total: result.results.length})}</Alert.Title>
        {failed > 0 ? <Alert.Description>{t("claims.suspend.resultFailed", {state: counts.claim_state, missing: counts.not_found})}</Alert.Description> : null}
      </Alert.Content>
      <Button size="sm" variant="tertiary" onPress={onClose}>
        {t("claims.suspend.dismiss")}
      </Button>
    </Alert>
  );
}

function ClaimDialog({act, selected, onClose, onSuspended}: {act: Act; selected: readonly AdminIpClaim[]; onClose: () => void; onSuspended: (result: SuspendIpClaimsResult) => void}) {
  const t = useTranslations("p7");
  const approve = useApproveClaim();
  const unapprove = useUnapproveClaim();
  const lift = useLiftClaim();
  const suspend = useSuspendClaims();

  if (act.kind === "suspend") {
    return (
      <ReasonAction
        onClose={onClose}
        status="danger"
        icon={<Icon name="lock" className="size-5" />}
        title={t("claims.suspend.title")}
        confirmLabel={t("claims.suspend.confirm", {count: selected.length})}
        testId="claims-suspend-confirm"
        run={async (value) => {
          const done = await suspend.mutateAsync({...value, items: selected.map((c) => ({tenant_id: c.tenant_id, claim_id: c.id}))});
          onSuspended(done);
        }}
      >
        <p className="text-sm">{t("claims.suspend.text", {count: selected.length})}</p>
      </ReasonAction>
    );
  }
  const {kind, claim} = act;
  const mutation = kind === "approve" ? approve : kind === "unapprove" ? unapprove : lift;
  return (
    <ReasonAction
      onClose={onClose}
      status={kind === "lift" ? "warning" : "accent"}
      icon={<Icon name={kind === "lift" ? "unlock" : "check"} className="size-5" />}
      title={t(`claims.${kind}.title`)}
      confirmLabel={t(`claims.${kind}.confirm`)}
      testId={`claim-${kind}-confirm`}
      run={(value) => mutation.mutateAsync({...value, tenantId: claim.tenant_id, claimId: claim.id})}
    >
      <p className="text-sm">{t.rich(`claims.${kind}.text`, {cidr: claim.cidr, phone: claim.tenant_phone_e164, tech: (chunks) => <Tech>{chunks}</Tech>})}</p>
    </ReasonAction>
  );
}

import {infiniteQueryOptions, queryOptions, useInfiniteQuery, useMutation, useQuery, useQueryClient} from "@tanstack/react-query";

import {pollEvery} from "../../activity.ts";
import {required} from "../../core.ts";
import type {components} from "../../generated/admin";
import {shouldRetry} from "../../queryDefaults.ts";
import {adminApi} from "../client.ts";
import {domainKeys} from "./domain.ts";
import {loose} from "./loose.ts";
import type {
  AcmeAccountCa,
  AcmeOrderRow,
  AcmeSettings,
  AcmeSettingsPut,
  BundleKind,
  BundleRow,
  BundleUpload,
  BundleUploadCreated,
  CertificateRow,
  IssueRequest,
  NodeBundles,
  Page,
  RevokeReason,
  TrustView,
  UpdateClass,
  UpdatesView,
} from "./opsTypes.ts";

export * from "./opsTypes.ts";

export type CertificateChoice = components["schemas"]["CertificateChoice"];

// P6 operations, p6-ops 10.1 and 10.2: updates, bundles, the page upload, trust, certificates and ACME. O13 builds the routes, and the
// generated `admin.d.ts` has none of them yet, so every call goes through `opsCalls` below: ONE seam, typed on both sides (the shapes of
// `opsTypes.ts` in and out), over the admin client with its path typing set aside. When O13's OpenAPI is generated, the cast in `loose` goes
// and each call becomes an ordinary typed `adminApi` call with the same arguments; no page or hook changes. Every write is `admin-fresh`, so a
// screen calls the mutations through `useCheckedWrite().send`.


/** The admin polls these as often as the work changes: an order moves in seconds, a class in minutes. */
export const OPS_POLL_MS = 15_000;
/** The most bundle rows one page asks for. */
export const BUNDLE_PAGE_SIZE = 50;

export const opsKeys = {
  all: ["admin", "ops"] as const,
  updates: ["admin", "ops", "updates"] as const,
  bundles: (kind: BundleKind | null) => ["admin", "ops", "bundles", kind ?? "all"] as const,
  bundlesAll: ["admin", "ops", "bundles"] as const,
  upload: ["admin", "ops", "upload"] as const,
  nodeBundles: (node: string) => ["admin", "ops", "node-bundles", node] as const,
  trust: ["admin", "ops", "trust"] as const,
  acme: ["admin", "ops", "acme"] as const,
  orders: ["admin", "ops", "orders"] as const,
  certificates: ["admin", "ops", "certificates"] as const,
};

/** Every call of 10.1 that the pages make, as plain functions. A page never builds a path. */
export const opsCalls = {
  async updates(signal?: AbortSignal): Promise<UpdatesView> {
    return required(await loose.GET("/updates", {signal})) as UpdatesView;
  },
  async setEnabled(cls: UpdateClass, enabled: boolean): Promise<void> {
    await loose.PUT("/updates/{class}", {params: {path: {class: cls}}, body: {enabled}});
  },
  async fetchNow(cls: UpdateClass): Promise<void> {
    await loose.POST("/updates/{class}:fetch", {params: {path: {class: cls}}});
  },
  async bundles(kind: BundleKind | null, cursor: string | undefined, signal?: AbortSignal): Promise<Page<BundleRow>> {
    return required(await loose.GET("/bundles", {params: {query: {kind: kind ?? undefined, cursor, limit: BUNDLE_PAGE_SIZE}}, signal})) as Page<BundleRow>;
  },
  async activate(id: string): Promise<void> {
    await loose.POST("/bundles/{id}:activate", {params: {path: {id}}});
  },
  async rollback(id: string): Promise<void> {
    await loose.POST("/bundles/{id}:rollback", {params: {path: {id}}});
  },
  async nodeBundles(id: string, signal?: AbortSignal): Promise<NodeBundles> {
    return required(await loose.GET("/nodes/{id}/bundles", {params: {path: {id}}, signal})) as NodeBundles;
  },
  async fetchOnNode(id: string, kind: BundleKind, version: number): Promise<void> {
    await loose.POST("/nodes/{id}/bundles:fetch", {params: {path: {id}}, body: {kind, version}});
  },
  async trust(signal?: AbortSignal): Promise<TrustView> {
    return required(await loose.GET("/trust", {signal})) as TrustView;
  },
  async acme(signal?: AbortSignal): Promise<AcmeSettings> {
    return required(await loose.GET("/settings/acme", {signal})) as AcmeSettings;
  },
  async putAcme(body: AcmeSettingsPut): Promise<AcmeSettings> {
    return required(await loose.PUT("/settings/acme", {body})) as AcmeSettings;
  },
  async acceptTerms(ca: AcmeAccountCa, termsUrl: string): Promise<void> {
    await loose.POST("/acme/accounts/{ca}:accept-terms", {params: {path: {ca}}, body: {terms_url: termsUrl}});
  },
  async deactivate(ca: AcmeAccountCa): Promise<void> {
    await loose.POST("/acme/accounts/{ca}:deactivate", {params: {path: {ca}}});
  },
  async orders(cursor: string | undefined, signal?: AbortSignal): Promise<Page<AcmeOrderRow>> {
    return required(await loose.GET("/acme/orders", {params: {query: {cursor, limit: 20}}, signal})) as Page<AcmeOrderRow>;
  },
  async certificates(cursor: string | undefined, signal?: AbortSignal): Promise<Page<CertificateRow>> {
    return required(await loose.GET("/certificates", {params: {query: {cursor, limit: 50}}, signal})) as Page<CertificateRow>;
  },
  async issue(body: IssueRequest): Promise<void> {
    await loose.POST("/certificates:issue", {body});
  },
  async revoke(id: string, reason: RevokeReason): Promise<{ids: string[]}> {
    const answer = await loose.POST("/certificates/{id}:revoke", {params: {path: {id}}, body: {reason}});
    return (answer.data as {ids: string[]} | undefined) ?? {ids: [id]};
  },
  async retire(id: string): Promise<void> {
    await loose.POST("/certificates/{id}:retire", {params: {path: {id}}});
  },
  /** The owner's choice of an uploaded `panel` or `admin` row (p6-ops 5.11). The answer names the row the next apply run puts in force. */
  async serve(id: string): Promise<CertificateChoice> {
    return required(await adminApi.POST("/certificates/{id}:serve", {params: {path: {id}}}));
  },
  async automatic(kind: CertificateChoice["kind"]): Promise<CertificateChoice> {
    return required(await adminApi.POST("/certificates:automatic", {body: {kind}}));
  },
};

/**
 * The page upload of 6.2 and 10.2, as the one object `uploadMachine.ts` drives. `current` is the one read the page needs beyond 10.1's
 * routes (an admin has at most one open upload, so a reload must find it): see the as-built note of 10.2.
 */
export const uploadCalls = {
  async current(signal?: AbortSignal): Promise<BundleUpload | null> {
    const answer = await loose.GET("/bundle-uploads", {signal});
    return (answer.data as BundleUpload | undefined) ?? null;
  },
  async create(sizeBytes: number, sha256: string): Promise<BundleUploadCreated> {
    return required(await loose.POST("/bundle-uploads", {body: {size_bytes: sizeBytes, sha256}})) as BundleUploadCreated;
  },
  /** One chunk: the raw bytes with the octet-stream type, not JSON. Answers the next chunk the server wants. */
  async chunk(id: string, n: number, bytes: Blob, signal?: AbortSignal): Promise<{next_chunk: number}> {
    return required(
      await loose.PUT("/bundle-uploads/{id}/chunks/{n}", {
        params: {path: {id, n}},
        body: bytes,
        bodySerializer: (body) => body,
        headers: {"Content-Type": "application/octet-stream"},
        signal,
      }),
    ) as {next_chunk: number};
  },
  async finish(id: string): Promise<void> {
    await loose.POST("/bundle-uploads/{id}:finish", {params: {path: {id}}});
  },
  async cancel(id: string): Promise<void> {
    await loose.DELETE("/bundle-uploads/{id}", {params: {path: {id}}});
  },
};
export type UploadCalls = typeof uploadCalls;

// ---- reads -------------------------------------------------------------------------------------------------------------------------

export const updatesQueryOptions = () =>
  queryOptions({queryKey: opsKeys.updates, queryFn: ({signal}) => opsCalls.updates(signal), refetchInterval: pollEvery(OPS_POLL_MS), retry: shouldRetry});
export const useUpdates = () => useQuery(updatesQueryOptions());

export const bundlesQueryOptions = (kind: BundleKind | null) =>
  infiniteQueryOptions({
    queryKey: opsKeys.bundles(kind),
    queryFn: ({pageParam, signal}) => opsCalls.bundles(kind, pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    refetchInterval: pollEvery(OPS_POLL_MS),
    retry: shouldRetry,
  });
export const useBundles = (kind: BundleKind | null) => useInfiniteQuery(bundlesQueryOptions(kind));

/** The open or last upload of this admin: asked when the dialog opens, and every 2 s while a finished one is still being checked (`received`). */
export const useCurrentUpload = () =>
  useQuery({
    queryKey: opsKeys.upload,
    queryFn: ({signal}) => uploadCalls.current(signal),
    refetchInterval: (query) => (query.state.data?.state === "received" ? 2000 : false),
    // A reopened dialog must see the server's row as it is now, not as it was when the last one closed.
    staleTime: 0,
    retry: shouldRetry,
  });

export const nodeBundlesQueryOptions = (node: string) =>
  queryOptions({queryKey: opsKeys.nodeBundles(node), queryFn: ({signal}) => opsCalls.nodeBundles(node, signal), refetchInterval: pollEvery(OPS_POLL_MS), retry: shouldRetry});
export const useNodeBundles = (node: string) => useQuery(nodeBundlesQueryOptions(node));

export const trustQueryOptions = () => queryOptions({queryKey: opsKeys.trust, queryFn: ({signal}) => opsCalls.trust(signal), retry: shouldRetry});
export const useTrust = () => useQuery(trustQueryOptions());

export const acmeQueryOptions = () =>
  queryOptions({queryKey: opsKeys.acme, queryFn: ({signal}) => opsCalls.acme(signal), refetchInterval: pollEvery(OPS_POLL_MS), retry: shouldRetry});
export const useAcmeSettings = (enabled = true) => useQuery({...acmeQueryOptions(), enabled});

export const ordersQueryOptions = () =>
  infiniteQueryOptions({
    queryKey: opsKeys.orders,
    queryFn: ({pageParam, signal}) => opsCalls.orders(pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    refetchInterval: pollEvery(OPS_POLL_MS),
    retry: shouldRetry,
  });
export const useAcmeOrders = () => useInfiniteQuery(ordersQueryOptions());

export const opsCertificatesQueryOptions = () =>
  infiniteQueryOptions({
    queryKey: opsKeys.certificates,
    queryFn: ({pageParam, signal}) => opsCalls.certificates(pageParam, signal),
    initialPageParam: undefined as string | undefined,
    getNextPageParam: (last) => last.next_cursor,
    refetchInterval: pollEvery(OPS_POLL_MS),
    retry: shouldRetry,
  });
export const useOpsCertificates = () => useInfiniteQuery(opsCertificatesQueryOptions());

// ---- writes ------------------------------------------------------------------------------------------------------------------------

/** After a write the lists that it can move are asked again. A failed write refreshes them too, because a refusal names a state that moved. */
function useRefresh() {
  const queryClient = useQueryClient();
  return (...keys: (readonly unknown[])[]) => Promise.all(keys.map((queryKey) => queryClient.invalidateQueries({queryKey})));
}

export function useSetUpdateEnabled() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {cls: UpdateClass; enabled: boolean}) => opsCalls.setEnabled(v.cls, v.enabled), onSettled: () => refresh(opsKeys.updates)});
}

export function useFetchUpdate() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (cls: UpdateClass) => opsCalls.fetchNow(cls), onSettled: () => refresh(opsKeys.updates)});
}

export function useActivateBundle() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (id: string) => opsCalls.activate(id), onSettled: () => refresh(opsKeys.bundlesAll, opsKeys.updates)});
}

export function useRollbackBundle() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (id: string) => opsCalls.rollback(id), onSettled: () => refresh(opsKeys.bundlesAll, opsKeys.updates)});
}

export function useFetchOnNode(node: string) {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {kind: BundleKind; version: number}) => opsCalls.fetchOnNode(node, v.kind, v.version), onSettled: () => refresh(opsKeys.nodeBundles(node))});
}

export function usePutAcme() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (body: AcmeSettingsPut) => opsCalls.putAcme(body),
    onSuccess: (settings) => queryClient.setQueryData(opsKeys.acme, settings),
  });
}

export function useAcceptTerms() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {ca: AcmeAccountCa; termsUrl: string}) => opsCalls.acceptTerms(v.ca, v.termsUrl), onSettled: () => refresh(opsKeys.acme)});
}

export function useDeactivateAccount() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (ca: AcmeAccountCa) => opsCalls.deactivate(ca), onSettled: () => refresh(opsKeys.acme)});
}

export function useIssueCertificate() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (body: IssueRequest) => opsCalls.issue(body), onSettled: () => refresh(opsKeys.orders, opsKeys.certificates)});
}

export function useRevokeCertificate() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (v: {id: string; reason: RevokeReason}) => opsCalls.revoke(v.id, v.reason), onSettled: () => refresh(opsKeys.certificates, opsKeys.orders, domainKeys.settings)});
}

export function useServeCertificate() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (id: string) => opsCalls.serve(id), onSettled: () => refresh(opsKeys.certificates, domainKeys.settings)});
}

export function useAutomaticCertificate() {
  const refresh = useRefresh();
  return useMutation({mutationFn: (kind: CertificateChoice["kind"]) => opsCalls.automatic(kind), onSettled: () => refresh(opsKeys.certificates, domainKeys.settings)});
}

/** The P4 route, as the Certificates page calls it: it refreshes this page's list as well as the Domain page's. */
export function useRetireOpsCertificate() {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: (id: string) => opsCalls.retire(id),
    onSettled: () =>
      Promise.all([opsKeys.certificates, domainKeys.certificates, domainKeys.settings].map((queryKey) => queryClient.invalidateQueries({queryKey}))),
  });
}

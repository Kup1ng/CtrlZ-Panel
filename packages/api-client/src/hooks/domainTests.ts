import {useMutation, useQuery} from "@tanstack/react-query";

import {pollEvery} from "../activity.ts";
import {api} from "../client.ts";
import {required} from "../core.ts";
import type {components} from "../generated/panel";
import {shouldRetry} from "../queryDefaults.ts";
import {isUuid} from "./support.ts";

// Spec p5 10.2 and 10.3: Domain Test. `POST /domain-tests` queues one test and answers 202 with its id; the page then reads
// `GET /domain-tests/{id}` every 300 ms until the test has ended, at most 12 s. The API itself ends every test within 10 s
// (`no_node` for a row still queued after 5 s, `timeout` for one still sent after 10 s), so the 12 s here is a stop for a server
// that does not answer, never the way a test normally ends.

export type DomainTestCreate = components["schemas"]["DomainTestCreate"];
export type DomainTest = components["schemas"]["DomainTest"];
export type DomainTestResult = components["schemas"]["DomainTestResult"];
export type DomainTestAnswer = components["schemas"]["DomainTestAnswer"];
export type DomainTestStep = components["schemas"]["DomainTestStep"];
export type DomainTestError = NonNullable<DomainTest["error"]>;
export type DomainTestStage = DomainTestResult["stage"];

export const DOMAIN_TEST_POLL_MS = 300;
export const DOMAIN_TEST_GIVE_UP_MS = 12_000;

export const domainTestKeys = {
  one: (id: string) => ["domain-tests", id] as const,
};

/** A test that will not change any more: its answer is in, or it failed. */
export const domainTestEnded = (test: Pick<DomainTest, "state"> | undefined): boolean => test?.state === "done" || test?.state === "failed";

/** `POST /domain-tests`: the answer is the id to poll. The source address of the browser is added by the API, never sent here. */
export function useCreateDomainTest() {
  return useMutation({
    mutationFn: async (body: DomainTestCreate) => required(await api.POST("/domain-tests", {body})),
  });
}

/**
 * One test, read every 300 ms while it is queued or sent. Polling stops by itself when the test has ended, and pauses while nobody is at the
 * page (`pollEvery`). `paused` is the page having given up: the query stays on the id, so the answer it holds is kept, and only the polling stops. The page decides what to do when 12 s pass with no end: the query does not know the time the test began.
 */
export function useDomainTest(id: string | undefined, paused = false) {
  return useQuery({
    queryKey: domainTestKeys.one(id ?? ""),
    queryFn: async ({signal}) => required(await api.GET("/domain-tests/{id}", {params: {path: {id: id!}}, signal})),
    enabled: isUuid(id),
    retry: shouldRetry,
    // An ended test is final, so it is never read again; a running one is always stale.
    staleTime: (query) => (domainTestEnded(query.state.data) ? Infinity : 0),
    refetchInterval: (query) => (paused || domainTestEnded(query.state.data) ? false : pollEvery(DOMAIN_TEST_POLL_MS)()),
  });
}

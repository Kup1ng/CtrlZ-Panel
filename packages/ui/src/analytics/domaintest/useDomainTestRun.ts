import {useCreateDomainTest, useDomainTest, domainTestEnded} from "@ctrlz/api-client/hooks/domainTests.ts";
import type {Endpoint} from "@ctrlz/api-client/hooks/endpoints.ts";
import {useState} from "react";

import {useRunClock} from "./useRunClock.ts";

// One Domain Test run (spec p5 10.2, step 6), shared by the Domain Test page and the Activity Log's "Test now": the POST, the poll every 300 ms
// (the hook), the 3 s and 12 s clocks, and the run as it was sent. A caller shows what it holds with `DomainTestOutput`.
//
// Polling ends with the page giving up, not only with the test: the hook cannot know the time the run began. The query itself stays on the
// run's id after that, so an answer already read is never dropped when the page stops waiting.

export type DomainTestRun = {id: string; domain: string; qtype: "A" | "AAAA"; endpoint: Endpoint};

export type DomainTestStart = {endpoint: Endpoint; domain: string; qtype: "A" | "AAAA"; /** A client of the Endpoint other than its own view. */ client?: string};

export function useDomainTestRun() {
  const [run, setRun] = useState<DomainTestRun | null>(null);
  const create = useCreateDomainTest();
  const runId = run?.id;
  const [gaveUp, setGaveUp] = useState<string | undefined>(undefined);
  const stopped = runId !== undefined && gaveUp === runId;
  const test = useDomainTest(runId, stopped);
  const ended = domainTestEnded(test.data);
  const waiting = create.isPending || (run !== null && !ended && !stopped && !(test.isError && !test.data));
  const {refetch} = test;
  const {slow} = useRunClock(runId, ended, async () => domainTestEnded((await refetch()).data), setGaveUp);

  /** Queues the test. It throws what the POST answers (a refused name, `test_running`, `rate_limited`) and leaves the run it showed as it was. */
  async function start({endpoint, domain, qtype, client}: DomainTestStart): Promise<void> {
    const created = await create.mutateAsync({endpoint_id: endpoint.id, domain, qtype, ...(client === undefined || client === "" ? {} : {client})});
    setRun({id: created.id, domain, qtype, endpoint});
  }

  return {run, test, waiting, slow, start, isStarting: create.isPending};
}

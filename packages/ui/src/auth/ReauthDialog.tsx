"use client";

import {meKeys, useMe} from "@ctrlz/api-client/hooks/me.ts";
import type {StepUpTarget} from "@ctrlz/api-client/stepUp.ts";
import {useQueryClient} from "@tanstack/react-query";
import {useTranslations} from "next-intl";
import {createContext, useCallback, useContext, useEffect, useMemo, useRef, useState, type ReactNode} from "react";

import {DialogFrame} from "../dialog/DialogFrame.tsx";
import {callWithRecovery, useApiErrorActions} from "../feedback/handleApiError.ts";
import {ReauthPanel} from "./ReauthPanel.tsx";

// Spec 12.1 and 14.3. A call that answers 403 `reauth_required` (the two hour window ended while a
// row was open, or a newer session is being ended) opens this dialog, and the call is repeated once
// when the person proved themselves. The dialog is state-only, as the spec asks of anything that
// holds a secret: nothing of it is in the address bar.
//
// A call that answers 403 `step_up_required` (a route of D88's every-time list, AUTH 3.5a) opens the same panel in step-up mode, made for
// the request that was refused, and is repeated once with the token the panel left in memory. Two such calls with different targets
// ask one after the other, because a token is for one request.
//
// One provider per page that can meet the error. `useRecoverable` hands out `run(call)`, which is
// `callWithRecovery` bound to the router, the session and this dialog.

type ReauthControl = {ask: () => Promise<boolean>; askStepUp: (target: StepUpTarget) => Promise<boolean>};
const ReauthContext = createContext<ReauthControl | null>(null);

export function ReauthProvider({children}: {children: ReactNode}) {
  const t = useTranslations("account");
  const {data: me} = useMe();
  const queryClient = useQueryClient();
  const [open, setOpen] = useState(false);
  const [dirty, setDirty] = useState(false);
  // Two calls that fail at once share one dialog and one answer.
  const waiting = useRef<{promise: Promise<boolean>; settle: (ok: boolean) => void} | null>(null);

  const ask = useCallback(() => {
    if (!waiting.current) {
      let settle: (ok: boolean) => void = () => undefined;
      const promise = new Promise<boolean>((resolve) => {
        settle = resolve;
      });
      waiting.current = {promise, settle};
      setOpen(true);
    }
    return waiting.current.promise;
  }, []);

  const answer = useCallback((ok: boolean) => {
    waiting.current?.settle(ok);
    waiting.current = null;
    setOpen(false);
  }, []);

  const [stepFor, setStepFor] = useState<StepUpTarget | null>(null);
  // The step-up dialog is a second frame, so it keeps its own "something was typed" flag for the discard ask.
  const [stepDirty, setStepDirty] = useState(false);
  const stepWaiting = useRef<((ok: boolean) => void) | null>(null);
  const stepQueue = useRef<Promise<unknown>>(Promise.resolve());
  const askStepUp = useCallback((target: StepUpTarget) => {
    const show = () =>
      new Promise<boolean>((resolve) => {
        stepWaiting.current = resolve;
        setStepFor(target);
      });
    const next = stepQueue.current.then(show, show);
    stepQueue.current = next.catch(() => undefined);
    return next;
  }, []);
  const answerStep = useCallback((ok: boolean) => {
    stepWaiting.current?.(ok);
    stepWaiting.current = null;
    setStepFor(null);
  }, []);

  const control = useMemo(() => ({ask, askStepUp}), [ask, askStepUp]);

  return (
    <ReauthContext value={control}>
      {children}
      <DialogFrame isOpen={open} isDirty={dirty} onClose={() => answer(false)} title={t("reauth.title")}>
        {open && me ? (
          <ReauthPanel
            me={me}
            onDone={() => {
              // The window is open now, and the account page shows when it ends (`Me.security.reauth_until`).
              void queryClient.invalidateQueries({queryKey: meKeys.all});
              answer(true);
            }}
            onCancel={() => answer(false)}
            submitLabel={t("reauth.confirm")}
            onDirty={setDirty}
          />
        ) : null}
      </DialogFrame>
      <DialogFrame isOpen={stepFor !== null} isDirty={stepDirty} onClose={() => answerStep(false)} title={t("reauth.eachTime")}>
        {stepFor && me ? (
          <ReauthPanel
            me={me}
            stepUpFor={stepFor}
            onDone={() => answerStep(true)}
            onCancel={() => answerStep(false)}
            submitLabel={t("reauth.confirm")}
            onDirty={setStepDirty}
          />
        ) : null}
      </DialogFrame>
    </ReauthContext>
  );
}

/** Opens the dialog and resolves `true` when the person proved themselves, `false` when they gave up. */
export function useReauth(): () => Promise<boolean> {
  const control = useContext(ReauthContext);
  if (!control) throw new Error("useReauth needs a ReauthProvider");
  return control.ask;
}

/** Opens the panel in step-up mode for one request (AUTH 3.5a). Resolves `true` when a token was made and waits in memory, `false` when they gave up. */
export function useStepUp(): (target: StepUpTarget) => Promise<boolean> {
  const control = useContext(ReauthContext);
  if (!control) throw new Error("useStepUp needs a ReauthProvider");
  return control.askStepUp;
}

/**
 * `run(call)`: the call, and once more after a reauth when it answers `reauth_required` (spec 14.3). Any
 * other global error is acted on as everywhere else; what is still thrown is the screen's to show unless
 * `isHandledError` says it was dealt with.
 */
export function useRecoverable() {
  const reauth = useReauth();
  const stepUp = useStepUp();
  const actions = useApiErrorActions({reauth, stepUp});
  // The actions are a new object every render; the latest one is read when the call fails, so `run` keeps its identity.
  const latest = useRef(actions);
  useEffect(() => {
    latest.current = actions;
  });
  return useCallback(<T,>(call: () => Promise<T>) => callWithRecovery(call, latest.current), []);
}

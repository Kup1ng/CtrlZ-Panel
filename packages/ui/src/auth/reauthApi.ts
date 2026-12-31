import {api} from "@ctrlz/api-client/client.ts";
import {required} from "@ctrlz/api-client/core.ts";
import {rememberStepUp, type ReauthRequest, type StepUpTarget} from "@ctrlz/api-client/stepUp.ts";
import {passkeyReauth} from "@ctrlz/api-client/webauthn.ts";
import {toAsciiDigits} from "@ctrlz/i18n/digits.ts";

// The reauth routes of AUTH 3.5, one function each. `POST /auth/reauth` answers 204 with fresh cookies
// and opens a two hour window (D88) that the server tracks; nothing here remembers it (spec 12.1). The codes
// leave as ASCII digits whatever the user typed, as in authApi.ts.
//
// With a `for` (AUTH 3.5a) the same calls make a token for that one request instead: 201, no window, no new cookie. The token is
// handed to api-client/stepUp.ts, which puts it on the next request to that target and forgets it; nothing here keeps it.

export type ReauthProof =
  | {password: string; totp_code?: string; recovery_code?: string}
  | {totp_code: string}
  | {recovery_code: string}
  | {otp_challenge_id: string; otp_code: string};

export const reauthApi = {
  async prove(proof: ReauthProof, signal?: AbortSignal, target?: StepUpTarget) {
    const body: ReauthRequest = {...proof};
    if (body.totp_code !== undefined) body.totp_code = toAsciiDigits(body.totp_code);
    if (body.recovery_code !== undefined) body.recovery_code = toAsciiDigits(body.recovery_code);
    if (body.otp_code !== undefined) body.otp_code = toAsciiDigits(body.otp_code);
    if (target) body.for = target;
    const made = await api.POST("/auth/reauth", {body, signal});
    // 201 with a `for`: the token waits for the one repeat of the call that was refused.
    if (target && made.data && "token" in made.data) rememberStepUp(target, made.data.token);
  },

  /** `POST /auth/reauth/otp/request`: no body, no phone. The code goes to the session's own number. */
  async requestOtp(signal?: AbortSignal) {
    return required(await api.POST("/auth/reauth/otp/request", {signal}));
  },

  /** Begin, the browser's prompt and finish, as one call. With a target the answer is a token for it (AUTH 3.5a). */
  async passkey(signal?: AbortSignal, target?: StepUpTarget) {
    const token = await passkeyReauth({signal, for: target});
    if (target && token) rememberStepUp(target, token);
  },
};

export type ReauthOtpIssued = Awaited<ReturnType<typeof reauthApi.requestOtp>>;

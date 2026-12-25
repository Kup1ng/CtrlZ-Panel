import {ApiError} from "@ctrlz/api-client/errors.ts";
import {NextIntlClientProvider} from "next-intl";
import {renderToStaticMarkup} from "react-dom/server";
import {describe, expect, it} from "vitest";

import errorsEn from "../../../i18n/messages/en/errors.json";
import errorsFa from "../../../i18n/messages/fa/errors.json";
import {useErrorText} from "./errorText.ts";

// p2-profiles 3.4 (T-403). A rule's switch and the bar's Enable show a refusal as a toast of this line and nothing else, so a refusal over a
// limit has to say which limit it is.

function Line({error}: {error: unknown}) {
  return <p>{useErrorText()(error)}</p>;
}

const say = (lang: "en" | "fa", error: unknown) =>
  renderToStaticMarkup(
    <NextIntlClientProvider locale={lang} messages={{errors: lang === "en" ? errorsEn : errorsFa}}>
      <Line error={error} />
    </NextIntlClientProvider>,
  );

const exceeded = (name: string) => new ApiError(422, "validation_failed", undefined, undefined, [{name, code: "exceeded"}]);

describe.each(["en", "fa"] as const)("useErrorText over a limit (%s)", (lang) => {
  const words = lang === "en" ? errorsEn : errorsFa;

  // Mutant: the code's own sentence, "one of the values is not valid", with no value to check and no way out.
  it.each(["max_wildcards_per_suffix", "max_wildcards_per_profile", "lock_passwords"] as const)("names %s", (name) => {
    const html = say(lang, exceeded(name));
    expect(html).toContain(words.limits.names[name]);
    expect(html).not.toContain(words.validation_failed);
    expect(html).not.toContain("{what}");
  });

  // Mutant: every `exceeded` read as a limit, so a list that is only too long says "the limit of this section".
  it("keeps the code's sentence for an exceeded field that is not a limit this client names", () => {
    expect(say(lang, exceeded("/names"))).toBe(`<p>${words.validation_failed}</p>`);
  });
});

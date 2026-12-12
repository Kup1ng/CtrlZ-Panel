import {NextIntlClientProvider} from "next-intl";
import {renderToString} from "react-dom/server";
import {describe, expect, it, vi} from "vitest";

import docsEn from "../../i18n/messages/en/docs.json";
import setupEn from "../../i18n/messages/en/setup.json";
import commonEn from "../../i18n/messages/en/common.json";

const endpoints = vi.hoisted(() => ({state: {isPending: false, isError: false, endpoints: [] as unknown[]}}));
vi.mock("@ctrlz/api-client/hooks/endpoints.ts", () => ({useEndpoints: () => endpoints.state}));
vi.mock("@ctrlz/api-client/hooks/setup.ts", () => ({useResolverView: () => ({isPending: false, isError: false, data: undefined})}));

import {Values} from "../src/components/Values.tsx";

// A list of Endpoints that failed to load must not read as "you have no Endpoint": a person with Endpoints would be told they have none.

const html = () =>
  renderToString(
    <NextIntlClientProvider locale="en" messages={{common: commonEn, docs: docsEn, setup: setupEn}}>
      <Values keys="dns1" />
    </NextIntlClientProvider>,
  );

describe("Values before an Endpoint is chosen", () => {
  it("says the list could not be loaded when the request failed", () => {
    endpoints.state = {isPending: false, isError: true, endpoints: []};
    const out = html();
    expect(out).toContain(docsEn.values.failed);
    expect(out).not.toContain(docsEn.values.none);
  });

  it("says there is no Endpoint only when the list loaded and is empty", () => {
    endpoints.state = {isPending: false, isError: false, endpoints: []};
    expect(html()).toContain(docsEn.values.none);
  });
});

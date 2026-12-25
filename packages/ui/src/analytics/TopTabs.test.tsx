// @vitest-environment jsdom
import {cleanup, render, screen} from "@testing-library/react";
import {NextIntlClientProvider} from "next-intl";
import {afterEach, beforeAll, describe, expect, it, vi} from "vitest";

import en from "../../../i18n/messages/en/analytics.json";
import {TopTabs} from "./TopTabs.tsx";

// The Trending list is ordered by the change against the period before (spec p5-analytics 6.5). Where that period is not all there the
// server sends no items and says so, and the card must say why instead of showing its empty state.

const answer = vi.hoisted(() => ({data: undefined as unknown}));
vi.mock("@ctrlz/api-client/hooks/analytics.ts", () => ({
  useAnalyticsTop: () => ({data: answer.data, isPending: false, isError: false, error: null, isPlaceholderData: false, refetch: () => undefined}),
}));

const top = (more: object) => ({range: {from: 0, to: 3600, step: "5m", tz: "UTC"}, items: [], rest: 0, total: 9, coverage: {from: 0, to: 3600, share: 1, reasons: []}, ...more});

const card = () =>
  render(
    <NextIntlClientProvider locale="en" messages={{analytics: en}}>
      <TopTabs title="Endpoints" testId="endpoints" ariaLabel="Endpoints" tabs={[{id: "trending", label: "Trending", by: "endpoint", sort: "trending"}]} scope={{} as never} body={() => <p data-testid="list">list</p>} empty="Nothing here" />
    </NextIntlClientProvider>,
  );

describe("TopTabs, a trending list", () => {
  beforeAll(() => {
    // React Aria animates the tab indicator with the Web Animations API, which jsdom lacks.
    Element.prototype.getAnimations = () => [];
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
  });
  afterEach(cleanup);

  it("says there is no earlier period to compare with", () => {
    answer.data = top({comparable: false});
    card();
    expect(screen.getByTestId("top-not-comparable").textContent).toBe(en.kpi.change.incomplete);
    expect(screen.queryByText("Nothing here")).toBeNull();
    expect(screen.queryByTestId("list")).toBeNull();
  });

  it("is an ordinary empty list when the earlier period is whole", () => {
    answer.data = top({comparable: true});
    card();
    expect(screen.getByText("Nothing here")).toBeTruthy();
    expect(screen.queryByTestId("top-not-comparable")).toBeNull();
  });
});

// @vitest-environment jsdom
import {reactAriaLocale} from "@ctrlz/i18n/locale.ts";
import {cleanup, fireEvent, render, screen, within} from "@testing-library/react";
import {NextIntlClientProvider} from "next-intl";
import type {ReactNode} from "react";
import {I18nProvider} from "react-aria-components";
import {afterEach, beforeAll, beforeEach, describe, expect, it, vi} from "vitest";

import en from "../../../i18n/messages/en/analytics.json";
import fa from "../../../i18n/messages/fa/analytics.json";
import {GeoView, MAP_CODES} from "./GeoView.tsx";
import {KpiRow} from "./KpiRow.tsx";
import {mockGeo, mockKpis, mockSeries} from "./mock.ts";
import {StatsChart} from "./StatsChart.tsx";
import {resetChartModeMemory} from "./useChartMode.ts";

// The kit of the Statistics page on mock data, once in Persian (right to left) and once in English. Recharts draws only when its container has a
// size, and jsdom has none, so these tests hold what the kit itself decides: the markup, the keys, the zoom, the saved choice and the texts.

type Lang = "fa" | "en";
const messages = {fa, en};
const wrap = (lang: Lang, node: ReactNode) => (
  <I18nProvider locale={reactAriaLocale[lang]}>
    <NextIntlClientProvider locale={lang} messages={{analytics: messages[lang]}}>
      <div dir={lang === "fa" ? "rtl" : "ltr"}>{node}</div>
    </NextIntlClientProvider>
  </I18nProvider>
);

beforeAll(() => {
  // React Aria animates the Segment indicator with the Web Animations API, which jsdom lacks.
  Element.prototype.getAnimations = () => [];
  // Recharts measures its container with a ResizeObserver, which jsdom does not have.
  vi.stubGlobal(
    "ResizeObserver",
    class {
      observe() {}
      unobserve() {}
      disconnect() {}
    },
  );
});
beforeEach(() => {
  resetChartModeMemory();
  localStorage.clear();
});
afterEach(cleanup);

// A click as a mouse makes it: React Aria listens to the pointer events.
const press = (el: Element) => {
  const init = {pointerId: 1, pointerType: "mouse", button: 0, isPrimary: true, bubbles: true, cancelable: true};
  fireEvent.pointerDown(el, init);
  fireEvent.mouseDown(el, {button: 0});
  fireEvent.pointerUp(el, init);
  fireEvent.mouseUp(el, {button: 0});
  fireEvent.click(el, {button: 0, detail: 1});
};

const rect = (width: number) => ({left: 0, top: 0, right: width, bottom: 240, width, height: 240, x: 0, y: 0, toJSON: () => ({})});

const points = mockSeries(24);
const HOUR = 3_600_000;

describe.each(["fa", "en"] as const)("KpiRow, %s", (lang) => {
  const digit = lang === "fa" ? /[۰-۹]/ : /[0-9]/;
  const tiles = mockKpis(points);

  it("has the four tiles, each with a title, a value and the change in words", () => {
    render(wrap(lang, <KpiRow tiles={tiles} />));
    const list = screen.getByRole("list", {name: messages[lang].kpi.label});
    expect(within(list).getAllByRole("listitem")).toHaveLength(4);
    for (const [id, title] of [
      ["all", messages[lang].kpi.all],
      ["blocked", messages[lang].series.blocked],
      ["bypassed", messages[lang].series.bypassed],
      ["redirected", messages[lang].series.redirected],
    ] as const) {
      const tile = screen.getByTestId(`kpi-${id}`);
      expect(within(tile).getByRole("term").textContent).toContain(title);
      // The figure is in the locale's digits.
      expect(within(tile).getByRole("definition").textContent).toMatch(digit);
    }
    expect(screen.getByTestId("kpi-blocked").textContent).toContain(lang === "fa" ? "کاهش" : "Down");
    expect(screen.getByTestId("kpi-bypassed").textContent).toContain(lang === "fa" ? "افزایش" : "Up");
    // No earlier period: no chip, and the sentence says so where everyone reads it.
    const incomplete = within(screen.getByTestId("kpi-redirected")).getByTestId("kpi-incomplete");
    expect(incomplete.textContent).toBe(messages[lang].kpi.change.incomplete);
    expect(incomplete.className).not.toContain("sr-only");
  });

  it("says no data, and not incomplete, for a whole earlier period with nothing in it", () => {
    render(wrap(lang, <KpiRow tiles={[{id: "all", value: 3, previous: 0}]} />));
    expect(screen.getByTestId("kpi-all").textContent).toContain(messages[lang].kpi.change.none);
    expect(screen.queryByTestId("kpi-incomplete")).toBeNull();
  });

  it("shows the refused line on All queries only, and only above 0", () => {
    const {rerender} = render(wrap(lang, <KpiRow tiles={tiles} />));
    expect(screen.getAllByTestId("kpi-refused")).toHaveLength(1);
    expect(within(screen.getByTestId("kpi-all")).getByTestId("kpi-refused").textContent).toMatch(digit);
    const none = tiles.map((tile) => (tile.id === "all" ? {...tile, refused: 0} : {...tile, refused: 9}));
    rerender(wrap(lang, <KpiRow tiles={none} />));
    expect(screen.queryByTestId("kpi-refused")).toBeNull();
  });

  it("is a busy skeleton while loading", () => {
    render(wrap(lang, <KpiRow isLoading />));
    expect(screen.getByRole("list", {name: messages[lang].kpi.label}).getAttribute("aria-busy")).toBe("true");
  });
});

describe.each(["fa", "en"] as const)("StatsChart, %s", (lang) => {
  const m = messages[lang].chart;
  const handle = (which: "start" | "end") => screen.getByTestId("stats-rail").querySelector<HTMLElement>(`[data-handle="${which}"]`)!;
  // The plot and the rail are left to right in both languages, so the key that points right means "later" in both. React Aria's own arrows flip
  // with the page, ours do not: the page's direction is only in which physical key `useDirectionalKeys` calls next.
  const later = "ArrowRight";
  const earlier = "ArrowLeft";

  it("draws the plot left to right whatever the page's direction, with its legend and mode control", () => {
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    expect(screen.getByTestId("stats-plot").getAttribute("dir")).toBe("ltr");
    expect(screen.getByTestId("stats-rail").getAttribute("dir")).toBe("ltr");
    const legend = screen.getByRole("list", {name: m.legend});
    for (const text of [messages[lang].series.blocked, messages[lang].series.bypassed, messages[lang].series.redirected]) expect(legend.textContent).toContain(text);
    expect(screen.getByRole("radio", {name: m.type.line}).getAttribute("aria-checked")).toBe("true");
  });

  it("keeps Line or Bars in this browser", () => {
    const {unmount} = render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    expect(screen.getByTestId("stats-chart").getAttribute("data-mode")).toBe("line");
    press(screen.getByRole("radio", {name: m.type.bars}));
    expect(screen.getByTestId("stats-chart").getAttribute("data-mode")).toBe("bars");
    expect(localStorage.getItem("ctrlz.analytics.chart")).toBe("bars");
    unmount();
    // A new visit reads it back from storage.
    resetChartModeMemory();
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    expect(screen.getByTestId("stats-chart").getAttribute("data-mode")).toBe("bars");
  });

  it("still works when storage is refused", () => {
    const set = vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("refused");
    });
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    press(screen.getByRole("radio", {name: m.type.bars}));
    expect(screen.getByTestId("stats-chart").getAttribute("data-mode")).toBe("bars");
    set.mockRestore();
  });

  it("zooms with two handles, the arrow keys and Enter, and resets", () => {
    const onZoom = vi.fn();
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} onZoom={onZoom} />));
    const start = handle("start");
    const end = handle("end");
    expect(start.getAttribute("role")).toBe("slider");
    expect(start.getAttribute("aria-label")).toBe(m.zoom.start);
    expect(end.getAttribute("aria-label")).toBe(m.zoom.end);
    expect(end.getAttribute("aria-valuenow")).toBe("23");
    // Nothing to zoom to while the span is the whole view.
    expect(screen.getByRole("button", {name: m.zoom.apply})).toHaveProperty("disabled", true);

    fireEvent.keyDown(start, {key: later});
    fireEvent.keyDown(start, {key: later});
    fireEvent.keyDown(end, {key: earlier});
    expect(start.getAttribute("aria-valuenow")).toBe("2");
    expect(end.getAttribute("aria-valuenow")).toBe("22");
    // The spoken value is the step's date and time in the locale, not an index.
    expect(start.getAttribute("aria-valuetext")).toMatch(lang === "fa" ? /[۰-۹]/ : /[0-9]/);
    expect(screen.getByTestId("stats-shade")).not.toBeNull();

    fireEvent.keyDown(start, {key: "Enter"});
    expect(onZoom).toHaveBeenLastCalledWith({from: points[2]!.t, to: points[22]!.t + HOUR});
    expect(handle("start").getAttribute("aria-valuenow")).toBe("0");
    expect(handle("end").getAttribute("aria-valuenow")).toBe("20");
    expect(screen.getByTestId("stats-range")).not.toBeNull();

    press(screen.getByRole("button", {name: m.zoom.reset}));
    expect(onZoom).toHaveBeenLastCalledWith(null);
    expect(handle("end").getAttribute("aria-valuenow")).toBe("23");
    expect(screen.queryByRole("button", {name: m.zoom.reset})).toBeNull();
  });

  it("stops a handle one step short of the other, and Home, End and Escape work", () => {
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    const start = handle("start");
    fireEvent.keyDown(start, {key: "End"});
    expect(start.getAttribute("aria-valuenow")).toBe("22");
    fireEvent.keyDown(start, {key: "Home"});
    expect(start.getAttribute("aria-valuenow")).toBe("0");
    fireEvent.keyDown(handle("end"), {key: "Home"});
    expect(handle("end").getAttribute("aria-valuenow")).toBe("1");
    fireEvent.keyDown(handle("end"), {key: "Escape"});
    expect(handle("end").getAttribute("aria-valuenow")).toBe("23");
  });

  it("zooms to the span of a drag over the plot, to step edges", () => {
    const onZoom = vi.fn();
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} onZoom={onZoom} />));
    const plot = screen.getByTestId("stats-plot");
    // 544 wide: a 44px axis and an 8px margin leave a 492px plot. A line has points on the edges, so 23 steps of 21.39px.
    vi.spyOn(plot, "getBoundingClientRect").mockReturnValue(rect(544));
    const init = {pointerId: 1, button: 0, isPrimary: true, bubbles: true};
    fireEvent.pointerDown(plot, {...init, clientX: 44 + 21.39 * 4});
    fireEvent.pointerMove(plot, {...init, clientX: 44 + 21.39 * 10});
    expect(handle("start").getAttribute("aria-valuenow")).toBe("4");
    expect(handle("end").getAttribute("aria-valuenow")).toBe("10");
    fireEvent.pointerUp(plot, {...init, clientX: 44 + 21.39 * 10});
    expect(onZoom).toHaveBeenCalledWith({from: points[4]!.t, to: points[10]!.t + HOUR});
    expect(handle("end").getAttribute("aria-valuenow")).toBe("6");
  });

  it("ignores a press on the axis and a click that does not move", () => {
    const onZoom = vi.fn();
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} onZoom={onZoom} />));
    const plot = screen.getByTestId("stats-plot");
    vi.spyOn(plot, "getBoundingClientRect").mockReturnValue(rect(544));
    const init = {pointerId: 1, button: 0, isPrimary: true, bubbles: true};
    fireEvent.pointerDown(plot, {...init, clientX: 10});
    fireEvent.pointerMove(plot, {...init, clientX: 300});
    fireEvent.pointerUp(plot, {...init, clientX: 300});
    fireEvent.pointerDown(plot, {...init, clientX: 200});
    fireEvent.pointerUp(plot, {...init, clientX: 200});
    expect(onZoom).not.toHaveBeenCalled();
  });

  it("holds the same numbers in a table under a disclosure", () => {
    render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    const disclosure = screen.getByTestId("stats-table-disclosure") as HTMLDetailsElement;
    expect(screen.queryByRole("table")).toBeNull();
    disclosure.open = true;
    fireEvent(disclosure, new Event("toggle"));
    const table = screen.getByRole("table", {name: m.table.caption});
    expect(within(table).getAllByRole("row")).toHaveLength(points.length + 1);
    const first = within(table).getAllByRole("row")[1]!;
    expect(first.textContent).toContain(new Intl.NumberFormat(reactAriaLocale[lang]).format(points[0]!.blocked));
    expect(within(table).getByRole("columnheader", {name: messages[lang].series.redirected})).not.toBeNull();
  });

  it("says so when there is nothing in the range, and shows a skeleton while loading", () => {
    const empty = points.map((p) => ({...p, blocked: 0, bypassed: 0, redirected: 0}));
    const {rerender} = render(wrap(lang, <StatsChart points={empty} stepMs={HOUR} />));
    expect(screen.getByTestId("stats-chart-empty").textContent).toContain(m.empty);
    rerender(wrap(lang, <StatsChart points={undefined} stepMs={HOUR} />));
    expect(screen.getByTestId("stats-chart").getAttribute("aria-busy")).toBe("true");
  });

  it("keeps Reset zoom in a zoomed span that holds no queries", () => {
    // The whole range has traffic; the last twelve steps are quiet.
    const quiet = points.map((p, i) => (i < 12 ? p : {...p, blocked: 0, bypassed: 0, redirected: 0}));
    render(wrap(lang, <StatsChart points={quiet} stepMs={HOUR} />));
    fireEvent.keyDown(handle("start"), {key: "Home"});
    for (let i = 0; i < 14; i++) fireEvent.keyDown(handle("start"), {key: later});
    fireEvent.keyDown(handle("start"), {key: "Enter"});
    expect(screen.getByTestId("stats-chart-empty")).not.toBeNull();
    fireEvent.click(screen.getByRole("button", {name: m.zoom.reset}));
    expect(screen.queryByTestId("stats-chart-empty")).toBeNull();
    expect(screen.getByTestId("stats-plot")).not.toBeNull();
  });

  it("keeps the zoom when the parent hands over a new array with the same steps, and starts again for another series", () => {
    const {rerender} = render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    fireEvent.keyDown(handle("start"), {key: later});
    fireEvent.keyDown(handle("start"), {key: "Enter"});
    expect(handle("end").getAttribute("aria-valuenow")).toBe("22");
    rerender(wrap(lang, <StatsChart points={points.map((p) => ({...p}))} stepMs={HOUR} />));
    expect(screen.getByTestId("stats-range")).not.toBeNull();
    expect(handle("end").getAttribute("aria-valuenow")).toBe("22");
    rerender(wrap(lang, <StatsChart points={points.slice(0, 12)} stepMs={HOUR} />));
    expect(screen.queryByTestId("stats-range")).toBeNull();
  });

  it("says so when the table stops at 2000 rows", () => {
    const many = mockSeries(2001, 60_000);
    render(wrap(lang, <StatsChart points={many} stepMs={60_000} />));
    const disclosure = screen.getByTestId("stats-table-disclosure") as HTMLDetailsElement;
    disclosure.open = true;
    fireEvent(disclosure, new Event("toggle"));
    const table = screen.getByRole("table", {name: m.table.caption});
    expect(within(table).getAllByRole("row")).toHaveLength(2001);
    expect(screen.getByRole("region", {name: m.table.caption}).textContent).toContain(
      new Intl.NumberFormat(reactAriaLocale[lang]).format(2000),
    );
  });

  it("starts again at the whole span when new data arrives", () => {
    const {rerender} = render(wrap(lang, <StatsChart points={points} stepMs={HOUR} />));
    fireEvent.keyDown(handle("start"), {key: later});
    expect(handle("start").getAttribute("aria-valuenow")).toBe("1");
    rerender(wrap(lang, <StatsChart points={mockSeries(12, HOUR, undefined, 9)} stepMs={HOUR} />));
    expect(handle("start").getAttribute("aria-valuenow")).toBe("0");
    expect(handle("end").getAttribute("aria-valuenow")).toBe("11");
  });
});

describe.each(["fa", "en"] as const)("GeoView, %s", (lang) => {
  const names = new Intl.DisplayNames(reactAriaLocale[lang], {type: "region"});

  it("draws a focusable, named path for each country with traffic that the map holds, and leaves the rest as a picture", () => {
    render(wrap(lang, <GeoView rows={mockGeo} onSelect={() => {}} />));
    const svg = screen.getByTestId("geo-svg");
    expect(svg.getAttribute("aria-label")).toBe(messages[lang].geo.map);
    const focusable = svg.querySelectorAll("path[tabindex]");
    const drawn = mockGeo.filter((r) => MAP_CODES.includes(r.code));
    expect(drawn.length).toBeLessThan(mockGeo.length);
    expect(focusable).toHaveLength(drawn.length);
    for (const row of drawn) {
      const path = svg.querySelector(`path[data-code="${row.code}"]`)!;
      expect(path.getAttribute("aria-label")).toContain(names.of(row.code));
      expect(path.getAttribute("role")).toBe("button");
    }
    // The decoration is out of the accessibility tree.
    expect(svg.querySelector('path[data-code="CN"]')!.getAttribute("aria-hidden")).toBe("true");
    expect(svg.querySelector('path[data-code="CN"]')!.hasAttribute("tabindex")).toBe(false);
  });

  it("lists every country with traffic, the ones too small for the map too, with its name and count", () => {
    render(wrap(lang, <GeoView rows={mockGeo} />));
    const list = screen.getByRole("list", {name: messages[lang].geo.list});
    expect(within(list).getAllByRole("listitem")).toHaveLength(mockGeo.length);
    expect(list.textContent).toContain(names.of("MT")!);
    expect(list.querySelector('[data-code="MT"]')!.textContent).toContain(messages[lang].geo.noShape);
    expect(list.querySelector('[data-code="IR"]')!.textContent).not.toContain(messages[lang].geo.noShape);
    expect(list.textContent).toContain(names.of("IR")!);
  });

  it("selects by click and by Enter or Space on the map, and by the list's button", () => {
    const onSelect = vi.fn();
    render(wrap(lang, <GeoView rows={mockGeo} selected="DE" onSelect={onSelect} />));
    const svg = screen.getByTestId("geo-svg");
    fireEvent.click(svg.querySelector('path[data-code="US"]')!);
    expect(onSelect).toHaveBeenLastCalledWith("US");
    fireEvent.keyDown(svg.querySelector('path[data-code="TR"]')!, {key: "Enter"});
    expect(onSelect).toHaveBeenLastCalledWith("TR");
    fireEvent.keyDown(svg.querySelector('path[data-code="GB"]')!, {key: " "});
    expect(onSelect).toHaveBeenLastCalledWith("GB");
    expect(svg.querySelector('path[data-code="DE"]')!.getAttribute("aria-pressed")).toBe("true");
    expect(svg.querySelector('[data-overlay="DE"]')).not.toBeNull();
    const row = screen.getByTestId("geo-list").querySelector('[data-code="MT"] button')!;
    fireEvent.click(row);
    expect(onSelect).toHaveBeenLastCalledWith("MT");
  });

  it("only informs without onSelect: no button on the map, no button in the list", () => {
    render(wrap(lang, <GeoView rows={mockGeo} />));
    expect(screen.getByTestId("geo-svg").querySelector('path[role="button"]')).toBeNull();
    expect(screen.getByTestId("geo-list").querySelector("button")).toBeNull();
  });

  it("does not fail on a row whose code is empty or not a country: it is counted as Unknown and cannot refine", () => {
    const onSelect = vi.fn();
    const rows = [...mockGeo, {code: "", count: 40}, {code: "T1", count: 30}];
    render(wrap(lang, <GeoView rows={rows} onSelect={onSelect} />));
    const list = screen.getByTestId("geo-list");
    expect(within(list).getAllByRole("listitem")).toHaveLength(rows.length);
    expect(list.querySelector('[data-code="T1"]')!.textContent).toContain(messages[lang].geo.unknown);
    expect(list.querySelector('[data-code=""]')!.textContent).toContain(messages[lang].geo.unknown);
    expect(list.querySelector('[data-code="T1"] button')).toBeNull();
    expect(list.querySelector('[data-code="T1"]')!.textContent).not.toContain(messages[lang].geo.noShape);
  });

  it("says so when there is no country", () => {
    render(wrap(lang, <GeoView rows={[]} />));
    expect(screen.getByTestId("geo-empty").textContent).toContain(messages[lang].geo.empty);
  });

  it("makes no request at all", () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    render(wrap(lang, <GeoView rows={mockGeo} />));
    expect(fetchSpy).not.toHaveBeenCalled();
    expect(document.body.innerHTML).not.toMatch(/https?:\/\//);
    vi.unstubAllGlobals();
    // The stub of ResizeObserver was removed with it.
    vi.stubGlobal(
      "ResizeObserver",
      class {
        observe() {}
        unobserve() {}
        disconnect() {}
      },
    );
  });
});

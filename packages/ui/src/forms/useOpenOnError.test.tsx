// @vitest-environment jsdom
import {act, cleanup, renderHook} from "@testing-library/react";
import {afterEach, describe, expect, it} from "vitest";

import {useOpenOnError} from "./useOpenOnError.ts";

afterEach(cleanup);

describe("useOpenOnError", () => {
  it("opens when a message appears and stays open when it clears", () => {
    const {result, rerender} = renderHook(({error}) => useOpenOnError(false, error), {initialProps: {error: false}});
    expect(result.current[0]).toBe(false);
    rerender({error: true});
    expect(result.current[0]).toBe(true);
    rerender({error: false});
    expect(result.current[0]).toBe(true);
  });

  it("opens at once when the first render already has a message", () => {
    const {result} = renderHook(() => useOpenOnError(false, true));
    expect(result.current[0]).toBe(true);
  });

  it("lets the person close the section while a message shows", () => {
    const {result} = renderHook(() => useOpenOnError(false, true));
    act(() => result.current[1](false));
    expect(result.current[0]).toBe(false);
  });

  it("opens again for a new message after the person closed the section", () => {
    const {result, rerender} = renderHook(({error}) => useOpenOnError(false, error), {initialProps: {error: true}});
    act(() => result.current[1](false));
    rerender({error: false});
    rerender({error: true});
    expect(result.current[0]).toBe(true);
  });
});

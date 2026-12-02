// @vitest-environment jsdom
import {cleanup, fireEvent, render, screen} from "@testing-library/react";
import {useState} from "react";
import {afterEach, describe, expect, it, vi} from "vitest";

import {SwitchRow} from "./fields.tsx";

afterEach(cleanup);

// The drawn track is a plain span. Only Switch.Content (the React Aria SwitchButton) takes a press, so a track placed outside it is a switch
// a person cannot turn on (found on the Plain DNS switch of the Endpoint dialog, 2026-12-02).
const track = () => {
  const el = document.querySelector('[data-slot="switch-control"]');
  if (!el) throw new Error("the switch has no control");
  return el;
};

// A click as a mouse makes it: React Aria listens to the pointer events, and a bare click event would reach it as a keyboard-style press.
const press = (el: Element) => {
  const init = {pointerId: 1, pointerType: "mouse", button: 0, isPrimary: true, bubbles: true, cancelable: true};
  fireEvent.pointerDown(el, init);
  fireEvent.mouseDown(el, {button: 0});
  fireEvent.pointerUp(el, init);
  fireEvent.mouseUp(el, {button: 0});
  fireEvent.click(el, {button: 0, detail: 1});
};

function Harness({onChange, isDisabled}: {onChange: (on: boolean) => void; isDisabled?: boolean}) {
  const [on, setOn] = useState(false);
  return (
    <SwitchRow
      label="Plain DNS"
      description="Answer on port 53 as well"
      isSelected={on}
      isDisabled={isDisabled}
      onChange={(next) => {
        setOn(next);
        onChange(next);
      }}
    />
  );
}

describe("SwitchRow", () => {
  it("keeps the control inside the pressable content, and the description beside it", () => {
    render(<Harness onChange={() => {}} />);
    expect(track().closest('[data-slot="switch-content"]')).not.toBeNull();
    expect(screen.getByText("Answer on port 53 as well").closest('[data-slot="switch-content"]')).toBeNull();
  });

  it("turns on and off when the control itself is clicked", () => {
    const onChange = vi.fn();
    render(<Harness onChange={onChange} />);
    const input = screen.getByRole("switch", {name: "Plain DNS"});
    expect(input).toHaveProperty("checked", false);

    press(track());
    expect(onChange).toHaveBeenLastCalledWith(true);
    expect(input).toHaveProperty("checked", true);

    press(track());
    expect(onChange).toHaveBeenLastCalledWith(false);
    expect(onChange).toHaveBeenCalledTimes(2);
  });

  it("does nothing when the row is disabled", () => {
    const onChange = vi.fn();
    render(<Harness onChange={onChange} isDisabled />);
    press(track());
    expect(onChange).not.toHaveBeenCalled();
    expect(screen.getByRole("switch", {name: "Plain DNS"})).toHaveProperty("checked", false);
  });
});

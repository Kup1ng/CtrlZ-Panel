"use client";

import {Icon} from "@ctrlz/icons/Icon.tsx";
import {Button, buttonVariants} from "@heroui/react";
import {useTranslations} from "next-intl";
import {useState, type DragEvent, type KeyboardEvent} from "react";

// The order of a list of rows, by pointer and by keyboard (p4b-proxy 8.2). The handle of a row is dragged to another row with the mouse or a
// finger's long press; for a keyboard the handle takes Alt with the up and down arrows, and the two buttons beside it do the same one step at
// a time (they are also what a screen reader and a switch user reach). Every route to a new place ends in the same `onMove(from, to)`.

/**
 * A row that moves down is the one React puts back into the list (it inserts the node again), and a browser drops focus from an element
 * that is inserted again, so a keyboard user's second press would go nowhere. The control that had focus gets it back once the new order
 * is on the page; at an end of the list the button that pressed is now disabled, so focus goes to the first enabled control of the row.
 */
function keepFocus(el: HTMLElement) {
  requestAnimationFrame(() => {
    if (!el.isConnected) return;
    if (!el.matches(":disabled")) {
      el.focus();
      return;
    }
    el.closest<HTMLElement>('[role="group"]')?.querySelector<HTMLElement>("button:not(:disabled)")?.focus();
  });
}

export function useReorder(onMove: (from: number, to: number) => void) {
  const [dragging, setDragging] = useState<number | null>(null);
  const [over, setOver] = useState<number | null>(null);
  const end = () => {
    setDragging(null);
    setOver(null);
  };
  return {
    dragging,
    over,
    handleProps: (index: number) => ({
      draggable: true,
      onDragStart: (event: DragEvent<HTMLButtonElement>) => {
        event.dataTransfer.effectAllowed = "move";
        // Firefox starts no drag without data. What it holds is never read: the index is kept in state.
        event.dataTransfer.setData("text/plain", "row");
        setDragging(index);
      },
      onDragEnd: end,
      onKeyDown: (event: KeyboardEvent<HTMLButtonElement>) => {
        if (!event.altKey || (event.key !== "ArrowUp" && event.key !== "ArrowDown")) return;
        event.preventDefault();
        onMove(index, event.key === "ArrowUp" ? index - 1 : index + 1);
        keepFocus(event.currentTarget);
      },
    }),
    rowProps: (index: number) => ({
      onDragOver: (event: DragEvent<HTMLElement>) => {
        if (dragging === null) return;
        event.preventDefault();
        if (over !== index) setOver(index);
      },
      onDrop: (event: DragEvent<HTMLElement>) => {
        if (dragging === null) return;
        event.preventDefault();
        onMove(dragging, index);
        end();
      },
      "data-dragging": dragging === index ? "true" : undefined,
      "data-drop-target": over === index && dragging !== null && dragging !== index ? "true" : undefined,
    }),
  };
}

export type Reorder = ReturnType<typeof useReorder>;

export function ReorderControls({
  index,
  count,
  label,
  reorder,
  onMove,
  isDisabled,
}: {
  index: number;
  count: number;
  /** What the row is, for the names of the buttons ("Upstream 2 of group main"). */
  label: string;
  reorder: Reorder;
  onMove: (from: number, to: number) => void;
  isDisabled?: boolean;
}) {
  const t = useTranslations("nodes");
  return (
    <div className="flex shrink-0 items-center gap-1" role="group" aria-label={t("node.resolve.order.group", {name: label})}>
      <button
        type="button"
        disabled={isDisabled}
        aria-label={t("node.resolve.order.handle", {name: label})}
        aria-keyshortcuts="Alt+ArrowUp Alt+ArrowDown"
        title={t("node.resolve.order.handleHint")}
        className={buttonVariants({variant: "ghost", size: "sm", isIconOnly: true, className: "cursor-grab touch-none"})}
        {...reorder.handleProps(index)}
      >
        <Icon name="move" className="size-4" />
      </button>
      <Button isIconOnly size="sm" variant="ghost" isDisabled={isDisabled || index === 0} aria-label={t("node.resolve.order.up", {name: label})} onPress={(e) => {
          onMove(index, index - 1);
          if (e.target instanceof HTMLElement) keepFocus(e.target);
        }}>
        <Icon name="chevron" className="size-4 -rotate-90" />
      </Button>
      <Button isIconOnly size="sm" variant="ghost" isDisabled={isDisabled || index === count - 1} aria-label={t("node.resolve.order.down", {name: label})} onPress={(e) => {
          onMove(index, index + 1);
          if (e.target instanceof HTMLElement) keepFocus(e.target);
        }}>
        <Icon name="chevron" className="size-4 rotate-90" />
      </Button>
    </div>
  );
}

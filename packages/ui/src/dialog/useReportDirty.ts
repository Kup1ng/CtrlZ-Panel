"use client";

import {useEffect} from "react";

// A dialog's form holds the typed work, the dialog frame decides whether Escape, the backdrop and the close button may drop it.
// The form tells the frame through this hook, and takes it back when it unmounts, so a dialog that closes never leaves the
// frame believing there is something to keep (the frame forgets its question the same way, see DialogFrame).
export function useReportDirty(dirty: boolean, onDirty: ((dirty: boolean) => void) | undefined) {
  useEffect(() => {
    if (!onDirty) return;
    onDirty(dirty);
    return () => onDirty(false);
  }, [dirty, onDirty]);
}

import {useState} from "react";

// A section of a form that folds shut (More options, Advanced settings) must open when a field inside it gets a message, so the message and the
// focus are not hidden. The message only opens it once, as a state change: the open state stays the person's own, so the toggle keeps working
// while the message shows, and clearing the message (the first keystroke) does not fold the section the person is typing in.
// The state is adjusted while rendering, which is React's way to derive state from a changed input and avoids a frame with the section shut.
export function useOpenOnError(initiallyOpen: boolean, hasError: boolean): [boolean, (open: boolean) => void] {
  const [open, setOpen] = useState(initiallyOpen);
  const [hadError, setHadError] = useState(false);
  if (hasError !== hadError) {
    setHadError(hasError);
    if (hasError) setOpen(true);
  }
  return [open, setOpen];
}

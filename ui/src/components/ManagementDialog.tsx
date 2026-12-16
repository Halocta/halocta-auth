import type { ReactNode } from "react";
import { useModalDialog } from "./useModalDialog";

export function ManagementDialog({title, close, busy = false, children}: {
  title: string;
  close: () => void;
  busy?: boolean;
  children: ReactNode;
}) {
  const dialog = useModalDialog();
  return <dialog ref={dialog} aria-label={title} className="business-dialog-frame"
    onCancel={event => {event.preventDefault(); if (!busy) close();}}>
    {children}
  </dialog>;
}

import { useEffect, useId, useRef, type ReactNode } from "react";

import s from "./Dialog.module.css";

/**
 * Modal dialog over a dimmed backdrop; traps focus and closes with Esc
 * (native <dialog>, design: UsersDialogs).
 */
export function Dialog({
  open,
  title,
  width = 380,
  onClose,
  children,
}: {
  open: boolean;
  title: string;
  width?: number;
  onClose: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const el = ref.current;
    if (!el) return;
    if (open && !el.open) el.showModal();
    if (!open && el.open) el.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      className={s.dialog}
      aria-labelledby={titleId}
      onClose={onClose}
      onCancel={onClose}
      // Width is the only per-dialog layout value in the designs.
      style={{ width }}
    >
      {open && (
        <div className={s.inner}>
          <h2 id={titleId} className={s.title}>
            {title}
          </h2>
          {children}
        </div>
      )}
    </dialog>
  );
}

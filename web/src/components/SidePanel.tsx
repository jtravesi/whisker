import { useEffect, useId, useRef, type ReactNode } from "react";

import { Icon } from "./icons.tsx";
import { cx } from "./ui.tsx";
import s from "./SidePanel.module.css";

/**
 * A modal panel at the right of a dimmed page, which stays in sight (design:
 * LoginTest). Like Dialog, it traps the focus and closes with Esc.
 */
export function SidePanel({
  title,
  subtitle,
  footer,
  wide = false,
  onClose,
  children,
}: {
  title: string;
  subtitle: string;
  footer: ReactNode;
  /** For a table. */
  wide?: boolean;
  onClose: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  useEffect(() => {
    const el = ref.current;
    if (el && !el.open) el.showModal();
  }, []);
  return (
    <dialog
      ref={ref}
      className={cx(s.panel, wide && s.wide)}
      aria-labelledby={titleId}
      onClose={onClose}
    >
      <div className={s.inner}>
        <header className={s.head}>
          <div className={s.titles}>
            <h2 id={titleId} className={s.title}>
              {title}
            </h2>
            <span className={s.subtitle}>{subtitle}</span>
          </div>
          <button type="button" className={s.close} aria-label="Close panel" onClick={onClose}>
            <Icon name="cross" />
          </button>
        </header>
        <div className={s.body}>{children}</div>
        {footer && <footer className={s.foot}>{footer}</footer>}
      </div>
    </dialog>
  );
}

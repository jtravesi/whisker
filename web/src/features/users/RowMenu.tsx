import { Fragment, useEffect, useRef, useState } from "react";

import { Icon, type IconName } from "../../components/icons.tsx";
import { cx } from "../../components/ui.tsx";
import s from "./RowMenu.module.css";

export interface MenuAction {
  label: string;
  icon: IconName;
  onSelect: () => void;
  danger?: boolean;
  /** When set, the action is shown disabled with this reason. */
  disabledReason?: string;
  /** Draws a divider before this action. */
  separated?: boolean;
}

/** Per-row actions menu (design: Users, row menu). */
export function RowMenu({ label, actions }: { label: string; actions: MenuAction[] }) {
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    menu.current
      ?.querySelector<HTMLElement>("button[role=menuitem]")
      ?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        button.current?.focus();
      }
    };
    const onClick = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, [open]);

  return (
    <div ref={wrap} className={s.wrap}>
      <button
        ref={button}
        type="button"
        className={s.kebab}
        aria-label={label}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <Icon name="dots" />
      </button>
      {open && (
        <div ref={menu} role="menu" className={s.menu}>
          {actions.map((a) => (
            <Fragment key={a.label}>
              {a.separated && <div className={s.sep} />}
              {a.disabledReason ? (
                <div role="menuitem" aria-disabled="true" className={s.disabled}>
                  <span className={s.disabledLabel}>
                    <Icon name={a.icon} />
                    {a.label}
                  </span>
                  <span className={s.reason}>{a.disabledReason}</span>
                </div>
              ) : (
                <button
                  type="button"
                  role="menuitem"
                  className={cx(s.item, a.danger && s.danger)}
                  onClick={() => {
                    setOpen(false);
                    a.onSelect();
                  }}
                >
                  <Icon name={a.icon} />
                  {a.label}
                </button>
              )}
            </Fragment>
          ))}
        </div>
      )}
    </div>
  );
}

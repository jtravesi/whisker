import { Fragment, useEffect, useLayoutEffect, useRef, useState } from "react";

import { Icon, type IconName } from "./icons.tsx";
import { cx } from "./ui.tsx";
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

/** Between the menu and its button, and at least to the edge of the window. */
const GAP = 4;
const EDGE = 8;

/**
 * Puts the menu under its button, or above it when it does not fit below. It
 * is placed on the window, because tables scroll sideways and would cut it.
 */
function place(menu: HTMLElement, button: HTMLElement) {
  const b = button.getBoundingClientRect();
  const { width, height } = menu.getBoundingClientRect();
  const { clientWidth, clientHeight } = document.documentElement;
  const below = b.bottom + GAP;
  const above = b.top - GAP - height;
  const top = below + height > clientHeight - EDGE && above >= EDGE ? above : below;
  const left = Math.min(b.right - width, clientWidth - EDGE - width);
  menu.style.top = `${top}px`;
  menu.style.left = `${Math.max(EDGE, left)}px`;
}

/** Per-row actions menu (designs: Users and ProjectMembers, row menu). */
export function RowMenu({ label, actions }: { label: string; actions: MenuAction[] }) {
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  useLayoutEffect(() => {
    if (!open) return;
    const follow = () => {
      if (menu.current && button.current) place(menu.current, button.current);
    };
    follow();
    // Captured: the table's own scroll does not bubble.
    window.addEventListener("scroll", follow, true);
    window.addEventListener("resize", follow);
    return () => {
      window.removeEventListener("scroll", follow, true);
      window.removeEventListener("resize", follow);
    };
  }, [open]);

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
        <div ref={menu} role="menu" className={cx(s.menu, s.floating)}>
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

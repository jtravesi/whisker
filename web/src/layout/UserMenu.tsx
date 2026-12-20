import { useEffect, useRef, useState } from "react";
import { Link } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Chip, cx } from "../components/ui.tsx";
import { initials, useLogout, type CurrentUser } from "../session/session.ts";
import { chooseTheme, currentTheme, type Theme } from "../theme.ts";
import s from "./UserMenu.module.css";

const roleLabel = { admin: "Admin", user: "User" } as const;

/** User badge and its menu (design: Account, "User menu"). */
export function UserMenu({ user }: { user: CurrentUser }) {
  const [open, setOpen] = useState(false);
  const [theme, setTheme] = useState<Theme>(currentTheme());
  const logout = useLogout();
  const wrap = useRef<HTMLDivElement>(null);
  const badge = useRef<HTMLButtonElement>(null);
  const menu = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    menu.current?.querySelector<HTMLElement>("[role=menuitem]")?.focus({ preventScroll: true });
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        setOpen(false);
        badge.current?.focus();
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

  const pick = (t: Theme) => setTheme(chooseTheme(t));
  const close = () => setOpen(false);
  const name = user.display_name || user.username;

  return (
    <div ref={wrap}>
      <button
        ref={badge}
        type="button"
        className={s.badge}
        aria-haspopup="menu"
        aria-expanded={open}
        onClick={() => setOpen((o) => !o)}
      >
        <span className={s.avatar} aria-hidden="true">
          {initials(user)}
        </span>
        <span className={s.who}>
          <span className={s.name}>{name}</span>
          <span className={s.role}>{roleLabel[user.global_role]}</span>
        </span>
        <Icon name="chevronDown" />
      </button>
      {open && (
        <div ref={menu} role="menu" aria-label="Account" className={s.menu}>
          <div className={s.head}>
            <span className={cx(s.avatar, s.avatarLarge)} aria-hidden="true">
              {initials(user)}
            </span>
            <span className={s.who}>
              <span className={s.headName}>{name}</span>
              <span className={s.headSub}>
                {user.username} · {roleLabel[user.global_role]}
              </span>
            </span>
          </div>
          <div className={s.sep} />
          <Link to="/account#profile" role="menuitem" className={s.item} onClick={close}>
            <Icon name="user" />
            <span>Profile</span>
          </Link>
          <Link to="/account#password" role="menuitem" className={s.item} onClick={close}>
            <Icon name="key" />
            <span>Change password</span>
          </Link>
          <Link to="/account#mfa" role="menuitem" className={s.item} onClick={close}>
            <Icon name="shield" />
            <span className={s.grow}>Two-factor authentication</span>
            {user.mfa_enabled ? (
              <Chip tone="success" icon="check">
                On
              </Chip>
            ) : (
              <Chip tone="neutral" icon="cross">
                Off
              </Chip>
            )}
          </Link>
          <div className={s.themeBlock}>
            <span className={s.themeLabel} id="theme-label">
              Theme
            </span>
            <div role="group" aria-labelledby="theme-label" className={s.themeGroup}>
              <button
                type="button"
                className={s.themeButton}
                aria-pressed={theme === "dark"}
                onClick={() => pick("dark")}
              >
                <Icon name="moon" size={15} />
                Dark
              </button>
              <button
                type="button"
                className={s.themeButton}
                aria-pressed={theme === "light"}
                onClick={() => pick("light")}
              >
                <Icon name="sun" size={15} />
                Light
              </button>
            </div>
          </div>
          <div className={s.sep} />
          <button type="button" role="menuitem" className={s.item} onClick={() => void logout()}>
            <Icon name="logout" />
            <span>Log out</span>
          </button>
        </div>
      )}
    </div>
  );
}

import { NavLink, Outlet } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Logo } from "../components/Logo.tsx";
import type { CurrentUser } from "../session/session.ts";
import s from "./AppShell.module.css";
import { UserMenu } from "./UserMenu.tsx";

/**
 * App shell from the designs (Main, Account): sidebar with the brand, the
 * sections that exist so far, and the user badge with its menu.
 */
export function AppShell({ user }: { user: CurrentUser }) {
  return (
    <div className={s.shell}>
      <aside className={s.aside}>
        <div className={s.brand}>
          <Logo />
        </div>
        {/* Only sections that exist are listed (Projects arrives with
            F-002, ...): no placeholder entries. As in the design, Users sits
            in the bottom group, above the user badge. */}
        <div className={s.bottomGroup}>
          {user.global_role === "admin" && (
            <nav className={s.nav} aria-label="Admin">
              <NavLink to="/users">
                <Icon name="users" size={18} />
                Users
              </NavLink>
            </nav>
          )}
          <div className={s.bottom}>
            <UserMenu user={user} />
          </div>
        </div>
      </aside>
      <main className={s.main}>
        <Outlet />
      </main>
    </div>
  );
}

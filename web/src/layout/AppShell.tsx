import { Outlet } from "react-router";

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
        {/* Sections appear here, in a <nav className={s.nav}>, as their
            features land (Users in PR 3b, Projects with F-002, ...): no
            placeholder entries. */}
        <div className={s.bottom}>
          <UserMenu user={user} />
        </div>
      </aside>
      <main className={s.main}>
        <Outlet />
      </main>
    </div>
  );
}

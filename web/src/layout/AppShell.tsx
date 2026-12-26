import { NavLink, Outlet } from "react-router";

// The version of whisker (F-016): set there for each release.
import { version } from "../../package.json";
import { Icon } from "../components/icons.tsx";
import { Logo } from "../components/Logo.tsx";
import { SrOnly } from "../components/ui.tsx";
import { PendingCount } from "../features/targets/parts.tsx";
import type { CurrentUser } from "../session/session.ts";
import s from "./AppShell.module.css";
import { sourceOf } from "./source.ts";
import { UserMenu } from "./UserMenu.tsx";

/**
 * App shell from the designs (Main, Account, ProjectsStates): sidebar with
 * the brand, the sections that exist so far, and the user badge with its
 * menu.
 */
export function AppShell({ user }: { user: CurrentUser }) {
  return (
    <div className={s.shell}>
      <aside className={s.aside}>
        <div className={s.brand}>
          <Logo version={version} />
          <a
            className={s.source}
            href={user.source_url ?? sourceOf(version)}
            target="_blank"
            rel="noopener"
          >
            Source code
            <Icon name="newTab" size={12} />
            <SrOnly> (opens in a new tab)</SrOnly>
          </a>
        </div>
        {/* Only sections that exist are listed (Reports arrives with a later
            feature): no placeholder entries. As in the design, Users sits in
            the bottom group, above the user badge. */}
        <nav className={s.nav} aria-label="Main">
          <NavLink to="/dashboard">
            <Icon name="dashboard" size={18} />
            Dashboard
          </NavLink>
          <NavLink to="/projects">
            <Icon name="folder" size={18} />
            Projects
          </NavLink>
          <NavLink to="/scans">
            <Icon name="search" size={18} />
            Scans
          </NavLink>
          <NavLink to="/findings">
            <Icon name="warning" size={18} />
            Findings
          </NavLink>
        </nav>
        <div className={s.bottomGroup}>
          {user.global_role === "admin" && (
            <nav className={s.nav} aria-label="Admin">
              <NavLink to="/users">
                <Icon name="users" size={18} />
                Users
                <span className={s.navCount}>
                  <PendingCount
                    label={(n) => `${n} private ${n === 1 ? "address" : "addresses"} waiting`}
                  />
                </span>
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

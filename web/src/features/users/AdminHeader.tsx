import type { ReactNode } from "react";
import { NavLink } from "react-router";

import { PendingCount } from "../targets/parts.tsx";
import s from "./admin.module.css";

/** "Admin / Users" header with the Users | Audit log | Private addresses tabs. */
export function AdminHeader({ action }: { action?: ReactNode }) {
  const tabClass = s.tab ?? "";
  return (
    <>
      <div className={s.head}>
        <div className={s.titles}>
          <div className={s.eyebrow}>Admin</div>
          <h1 className={s.title}>Users</h1>
        </div>
        {action}
      </div>
      <nav className={s.tabs} aria-label="Users sections">
        {/* NavLink sets aria-current="page" on the active tab. */}
        <NavLink to="/users" end className={tabClass}>
          Users
        </NavLink>
        <NavLink to="/users/audit" className={tabClass}>
          Audit log
        </NavLink>
        <NavLink to="/users/private-addresses" className={tabClass}>
          Private addresses
          <PendingCount label={(n) => `(${n} pending)`} />
        </NavLink>
      </nav>
    </>
  );
}

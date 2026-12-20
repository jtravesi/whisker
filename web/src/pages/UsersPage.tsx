import { useQuery } from "@tanstack/react-query";
import { useMemo, useState } from "react";
import { useNavigate } from "react-router";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { Button, Chip, cx, Notice, SrOnly } from "../components/ui.tsx";
import { AdminHeader } from "../features/users/AdminHeader.tsx";
import s from "../features/users/admin.module.css";
import { formatLastLogin, lockTime, type User } from "../features/users/format.ts";
import { RowMenu, type MenuAction } from "../features/users/RowMenu.tsx";
import {
  resetPassword,
  UserDialogs,
  USERS_KEY,
  type DialogState,
} from "../features/users/UserDialogs.tsx";
import type { CurrentUser } from "../session/session.ts";

async function fetchUsers(): Promise<User[]> {
  const { data, response } = await api.GET("/api/v1/users");
  if (!data) throw new Error(`GET /users failed: ${response.status}`);
  return data.users;
}

export function useUsers() {
  return useQuery({ queryKey: USERS_KEY, queryFn: fetchUsers });
}

type Filter = "all" | string;

/** Users admin (design: Users). */
export function UsersPage({ me }: { me: CurrentUser }) {
  const users = useUsers();
  const navigate = useNavigate();
  const [search, setSearch] = useState("");
  const [role, setRole] = useState<Filter>("all");
  const [status, setStatus] = useState<Filter>("all");
  const [mfa, setMfa] = useState<Filter>("all");
  const [dialog, setDialog] = useState<DialogState>(null);
  const [error, setError] = useState("");

  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (users.data ?? []).filter(
      (u) =>
        (!q || u.username.includes(q) || u.display_name.toLowerCase().includes(q)) &&
        (role === "all" || u.global_role === role) &&
        (status === "all" || u.status === status) &&
        (mfa === "all" || String(u.mfa_enabled) === mfa),
    );
  }, [users.data, search, role, status, mfa]);

  function actionsFor(u: User): MenuAction[] {
    const self = u.id === me.id;
    const actions: MenuAction[] = [];
    if (u.status === "locked")
      actions.push({
        label: "Unlock",
        icon: "lock",
        onSelect: () => setDialog({ kind: "unlock", user: u }),
      });
    actions.push({
      label: "Change role",
      icon: "star",
      onSelect: () => setDialog({ kind: "role", user: u }),
      ...(self ? { disabledReason: "You can't remove your own admin role." } : {}),
    });
    actions.push({
      label: "Reset password",
      icon: "key",
      // A reset signs the user out everywhere; on your own account that
      // would end this session and lose the temporary password. Change it
      // from the Account page instead.
      onSelect: self
        ? () => void navigate("/account#password")
        : () => {
            setError("");
            void resetPassword(u).then((r) =>
              "password" in r
                ? setDialog({ kind: "passwordReset", user: u, password: r.password })
                : setError(r.error),
            );
          },
    });
    if (u.mfa_enabled)
      actions.push({
        label: "Reset MFA",
        icon: "shield",
        onSelect: () => setDialog({ kind: "resetMfa", user: u }),
      });
    if (u.status === "disabled") {
      actions.push({
        label: "Enable",
        icon: "check",
        separated: true,
        onSelect: () => setDialog({ kind: "enable", user: u }),
      });
    } else {
      actions.push({
        label: "Disable",
        icon: "ban",
        danger: true,
        separated: true,
        onSelect: () => setDialog({ kind: "disable", user: u }),
        ...(self ? { disabledReason: "You can't disable your own account." } : {}),
      });
    }
    return actions;
  }

  const count = users.data?.length ?? 0;
  return (
    <>
      <AdminHeader
        action={
          <Button compact icon="plus" onClick={() => setDialog({ kind: "create" })}>
            New user
          </Button>
        }
      />
      <div className={s.filters}>
        <label className={s.search}>
          <Icon name="search" />
          <SrOnly>Search</SrOnly>
          <input
            type="search"
            placeholder="Search username or name…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </label>
        <select
          className={s.select}
          aria-label="Role"
          value={role}
          onChange={(e) => setRole(e.target.value)}
        >
          <option value="all">Role: All</option>
          <option value="admin">Role: Admin</option>
          <option value="user">Role: User</option>
        </select>
        <select
          className={s.select}
          aria-label="Status"
          value={status}
          onChange={(e) => setStatus(e.target.value)}
        >
          <option value="all">Status: All</option>
          <option value="active">Status: Active</option>
          <option value="locked">Status: Locked</option>
          <option value="disabled">Status: Disabled</option>
        </select>
        <select
          className={s.select}
          aria-label="MFA"
          value={mfa}
          onChange={(e) => setMfa(e.target.value)}
        >
          <option value="all">MFA: All</option>
          <option value="true">MFA: On</option>
          <option value="false">MFA: Off</option>
        </select>
      </div>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      {users.isError && (
        <Notice tone="error" icon="alert">
          The users could not be loaded. Reload the page to try again.
        </Notice>
      )}
      <div className={s.tableWrap}>
        <table className={s.table}>
          <thead>
            <tr>
              <th>Username</th>
              <th>Display name</th>
              <th>Global role</th>
              <th>MFA</th>
              <th>Status</th>
              <th>Last login</th>
              <th>
                <SrOnly>Actions</SrOnly>
              </th>
            </tr>
          </thead>
          <tbody>
            {visible.map((u) => (
              <tr key={u.id}>
                <td>
                  <span className={s.nameCell}>
                    <span className={s.mono}>{u.username}</span>
                    {u.id === me.id && <Chip tone="accent">You</Chip>}
                  </span>
                </td>
                <td>{u.display_name}</td>
                <td>
                  {u.global_role === "admin" ? (
                    <Chip tone="accent" icon="star">
                      Admin
                    </Chip>
                  ) : (
                    <span className={s.dim}>User</span>
                  )}
                </td>
                <td>
                  {u.mfa_enabled ? (
                    <Chip tone="success" icon="check">
                      On
                    </Chip>
                  ) : (
                    <Chip tone="neutral" icon="cross">
                      Off
                    </Chip>
                  )}
                </td>
                <td>
                  <StatusChip user={u} />
                </td>
                <td className={s.dim}>{formatLastLogin(u.last_login_at)}</td>
                <td className={s.actionsCell}>
                  <RowMenu label={`Actions for ${u.username}`} actions={actionsFor(u)} />
                </td>
              </tr>
            ))}
            {users.isSuccess && visible.length === 0 && (
              <tr>
                <td colSpan={7} className={cx(s.empty)}>
                  No users match these filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {users.isSuccess && (
        <p className={s.footer}>
          {count} {count === 1 ? "user" : "users"}
        </p>
      )}
      <UserDialogs state={dialog} onChange={setDialog} />
    </>
  );
}

function StatusChip({ user }: { user: User }) {
  switch (user.status) {
    case "locked":
      return (
        <Chip tone="violet" icon="lock">
          Locked until {lockTime(user.locked_until)}
        </Chip>
      );
    case "disabled":
      return (
        <Chip tone="neutral" icon="ban">
          Disabled
        </Chip>
      );
    default:
      return (
        <Chip tone="success" icon="check">
          Active
        </Chip>
      );
  }
}

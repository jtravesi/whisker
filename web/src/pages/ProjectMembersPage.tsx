import { useState, type FormEvent } from "react";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { RowMenu, type MenuAction } from "../components/RowMenu.tsx";
import { Button, Chip, cx, Notice, SrOnly } from "../components/ui.tsx";
import { useCandidates, useMembers, useRefreshProjects } from "../features/projects/api.ts";
import {
  canManage,
  errorText,
  formatDate,
  isArchived,
  memberName,
  ROLE_LABELS,
  ROLES,
  SEARCH_MIN,
  type Member,
  type MemberUser,
  type Project,
  type ProjectRole,
} from "../features/projects/format.ts";
import { ProjectDialogs, type ProjectDialogState } from "../features/projects/ProjectDialogs.tsx";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import {
  Avatar,
  MAX_RESULTS,
  overflowLine,
  RoleChip,
  Select,
  UserCombobox,
} from "../features/projects/parts.tsx";
import p from "../features/projects/projects.module.css";
import a from "../features/users/admin.module.css";

const LAST_MANAGER = "A project needs at least one Manager.";

/** Members tab of a project (design: ProjectMembers). */
export function ProjectMembersPage() {
  const { project, me } = useProjectContext();
  const members = useMembers(project.id);
  const [dialog, setDialog] = useState<ProjectDialogState>(null);
  // Analysts, Viewers and archived projects get the read-only table.
  const editable = canManage(project, me) && !isArchived(project);
  const list = members.data ?? [];
  const managers = list.filter((m) => m.role === "manager").length;

  function actionsFor(m: Member): MenuAction[] {
    const onlyManager = m.role === "manager" && managers <= 1;
    return [
      {
        label: "Change role",
        icon: "star",
        onSelect: () => setDialog({ kind: "role", member: m }),
        ...(onlyManager ? { disabledReason: LAST_MANAGER } : {}),
      },
      {
        label: onlyManager ? "Remove" : "Remove from project",
        icon: "cross",
        danger: true,
        separated: true,
        onSelect: () => setDialog({ kind: "remove", member: m }),
        ...(onlyManager ? { disabledReason: LAST_MANAGER } : {}),
      },
    ];
  }

  return (
    <>
      {editable && <AddMember project={project} />}
      {members.isError && (
        <Notice tone="error" icon="alert">
          The members could not be loaded. Reload the page to try again.
        </Notice>
      )}
      <div className={a.tableWrap}>
        <table className={a.table}>
          <thead>
            <tr>
              <th>Member</th>
              <th>Role</th>
              <th>Added</th>
              {editable && (
                <th>
                  <SrOnly>Actions</SrOnly>
                </th>
              )}
            </tr>
          </thead>
          <tbody>
            {list.map((m) => (
              <tr key={m.user.id}>
                <td>
                  <div className={p.memberCell}>
                    <Avatar user={m.user} size={30} />
                    <div className={p.memberText}>
                      <span className={p.memberName}>
                        {memberName(m.user)}
                        {m.status === "disabled" && (
                          <Chip tone="neutral" icon="ban">
                            Disabled
                          </Chip>
                        )}
                      </span>
                      <span className={p.username}>{m.user.username}</span>
                    </div>
                  </div>
                </td>
                <td>
                  <RoleChip role={m.role} />
                </td>
                <td className={p.date}>{formatDate(m.added_at)}</td>
                {editable && (
                  <td className={a.actionsCell}>
                    <RowMenu label={`Actions for ${memberName(m.user)}`} actions={actionsFor(m)} />
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {members.isSuccess && (
        <p className={a.footer}>
          {list.length} {list.length === 1 ? "member" : "members"}
        </p>
      )}
      <ProjectDialogs project={project} state={dialog} onChange={setDialog} />
    </>
  );
}

/** Add member box: search active non-members, pick a role, add. */
function AddMember({ project }: { project: Project }) {
  const refresh = useRefreshProjects();
  const [query, setQuery] = useState("");
  const [picked, setPicked] = useState<MemberUser | null>(null);
  const [role, setRole] = useState<ProjectRole>("analyst");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const typed = [...query.trim()].length;
  const searching = !picked && typed >= SEARCH_MIN;
  const candidates = useCandidates(project.id, searching ? query : "");
  const found = searching && candidates.isSuccess ? candidates.data : undefined;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!picked) return;
    setBusy(true);
    setError("");
    try {
      const { error: err, response } = await api.POST("/api/v1/projects/{projectId}/members", {
        params: { path: { projectId: project.id } },
        body: { user_id: picked.id, role },
      });
      if (response.ok) {
        setPicked(null);
        setQuery("");
        await refresh();
      } else setError(errorText(err));
    } catch {
      setError(errorText(null));
    } finally {
      setBusy(false);
    }
  }

  const footer = found
    ? (overflowLine(found.total) ??
      `${found.users.length} of ${found.total} matches · up to ${MAX_RESULTS} shown`)
    : null;

  return (
    <form className={cx(p.panel, p.addCard)} onSubmit={submit} noValidate aria-label="Add member">
      <h2 className={p.cardTitle}>Add member</h2>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <div className={p.addRow}>
        <div className={cx(p.field, p.addUser)}>
          <UserCombobox
            label="User"
            placeholder="Search by username or display name"
            query={query}
            onQueryChange={setQuery}
            selected={picked}
            onSelect={setPicked}
            results={found?.users}
            footer={footer}
          />
        </div>
        <Select
          label="Role"
          fieldClassName={cx(p.field, p.addRole)}
          value={role}
          onChange={(e) => setRole(e.target.value as ProjectRole)}
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABELS[r]}
            </option>
          ))}
        </Select>
        <Button type="submit" icon="plus" disabled={!picked || busy}>
          Add
        </Button>
      </div>
      {!picked && typed > 0 && typed < SEARCH_MIN && (
        <span className={p.searchHint}>
          <Icon name="info" size={14} />
          Type at least 2 characters.
        </span>
      )}
      {candidates.isError && searching && (
        <Notice tone="error" icon="alert">
          The search failed. Try again.
        </Notice>
      )}
      {found && found.users.length === 0 && (
        <div role="status" className={p.noMatches}>
          <Icon name="search" />
          No matching users. Disabled accounts and current members are not listed.
        </div>
      )}
    </form>
  );
}

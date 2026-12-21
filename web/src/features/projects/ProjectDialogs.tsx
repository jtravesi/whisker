import { useState, type FormEvent, type ReactNode } from "react";

import { api } from "../../api/client.ts";
import { Dialog } from "../../components/Dialog.tsx";
import { Icon, type IconName } from "../../components/icons.tsx";
import { Button, cx, Notice, ui } from "../../components/ui.tsx";
import { useRefreshProjects } from "./api.ts";
import {
  errorText,
  memberName,
  ROLE_HINTS,
  ROLE_LABELS,
  ROLES,
  type Member,
  type Project,
  type ProjectRole,
} from "./format.ts";
import { Select } from "./parts.tsx";
import s from "./projects.module.css";

export type ProjectDialogState =
  { kind: "archive" | "restore" | "delete" } | { kind: "role" | "remove"; member: Member } | null;

/** The dialogs of the project screens (design: ProjectDialogs). */
export function ProjectDialogs({
  project,
  state,
  onChange,
  onDeleted,
}: {
  project: Project;
  state: ProjectDialogState;
  onChange: (s: ProjectDialogState) => void;
  onDeleted?: () => void;
}) {
  const close = () => onChange(null);
  const path = { projectId: project.id };
  if (!state) return null;
  switch (state.kind) {
    case "archive":
      return (
        <ConfirmDialog
          title={`Archive ${project.name}?`}
          confirm="Archive project"
          icon="lock"
          danger
          onClose={close}
          run={() => api.POST("/api/v1/projects/{projectId}/archive", { params: { path } })}
        >
          <p className={s.dialogText}>The project becomes read-only:</p>
          <ul className={s.dialogList}>
            <li>No edits to settings</li>
            <li>No member changes</li>
            <li>No uploads or scans</li>
            <li>No triage changes</li>
          </ul>
          <p className={s.dialogText}>
            Findings and reports stay viewable. A Manager or admin can restore it at any time.
          </p>
        </ConfirmDialog>
      );
    case "restore":
      return (
        <ConfirmDialog
          title={`Restore ${project.name}?`}
          confirm="Restore project"
          icon="refresh"
          onClose={close}
          run={() => api.POST("/api/v1/projects/{projectId}/restore", { params: { path } })}
        >
          <p className={s.dialogText}>
            The project becomes editable again. Members keep their roles.
          </p>
        </ConfirmDialog>
      );
    case "delete":
      return <DeleteDialog project={project} onClose={close} onDeleted={onDeleted} />;
    case "role":
      return <RoleDialog project={project} member={state.member} onClose={close} />;
    case "remove": {
      const who = memberName(state.member.user);
      return (
        <ConfirmDialog
          title={`Remove ${who} from ${project.name}?`}
          confirm="Remove"
          danger
          onClose={close}
          run={() =>
            api.DELETE("/api/v1/projects/{projectId}/members/{userId}", {
              params: { path: { ...path, userId: state.member.user.id } },
            })
          }
        >
          <p className={s.dialogText}>
            {who} loses access to this project immediately. Their findings, comments and triage
            history are kept.
          </p>
        </ConfirmDialog>
      );
    }
  }
}

type Result = { error?: unknown; response: Response };

/** Runs a change and, on success, refreshes the project queries. */
function useRun() {
  const refresh = useRefreshProjects();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function run(call: () => Promise<Result>, refreshNow = true): Promise<boolean> {
    setBusy(true);
    setError("");
    try {
      const { error: err, response } = await call();
      if (response.ok) {
        if (refreshNow) await refresh();
        return true;
      }
      setError(errorText(err));
    } catch {
      setError(errorText(null));
    } finally {
      setBusy(false);
    }
    return false;
  }
  return { busy, error, run, refresh };
}

function ConfirmDialog({
  title,
  confirm,
  icon,
  danger = false,
  onClose,
  run: call,
  children,
}: {
  title: string;
  confirm: string;
  icon?: IconName;
  danger?: boolean;
  onClose: () => void;
  run: () => Promise<Result>;
  children: ReactNode;
}) {
  const { busy, error, run } = useRun();
  return (
    <Dialog open title={title} width={400} onClose={onClose}>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      {children}
      <div className={s.buttons}>
        <Button variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button
          variant={danger ? "danger" : "primary"}
          disabled={busy}
          onClick={() => void run(call).then((ok) => ok && onClose())}
          {...(icon ? { icon } : {})}
        >
          {confirm}
        </Button>
      </div>
    </Dialog>
  );
}

function RoleDialog({
  project,
  member,
  onClose,
}: {
  project: Project;
  member: Member;
  onClose: () => void;
}) {
  const [role, setRole] = useState<ProjectRole>(member.role);
  const { busy, error, run } = useRun();

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (role === member.role) {
      onClose();
      return;
    }
    const ok = await run(() =>
      api.PATCH("/api/v1/projects/{projectId}/members/{userId}", {
        params: { path: { projectId: project.id, userId: member.user.id } },
        body: { role },
      }),
    );
    if (ok) onClose();
  }

  return (
    <Dialog open title={`Change role for ${memberName(member.user)}`} width={400} onClose={onClose}>
      <form className={s.form} onSubmit={submit} noValidate>
        {error && (
          <Notice tone="error" icon="alert">
            {error}
          </Notice>
        )}
        <Select
          label={`Role in ${project.name}`}
          fieldClassName={s.field}
          value={role}
          onChange={(e) => setRole(e.target.value as ProjectRole)}
        >
          {ROLES.map((r) => (
            <option key={r} value={r}>
              {ROLE_LABELS[r]}
            </option>
          ))}
        </Select>
        <span className={s.hint}>{ROLE_HINTS[role]}</span>
        <div className={s.buttons}>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            Change role
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function DeleteDialog({
  project,
  onClose,
  onDeleted,
}: {
  project: Project;
  onClose: () => void;
  onDeleted: (() => void) | undefined;
}) {
  const [typed, setTyped] = useState("");
  const { busy, error, run, refresh } = useRun();
  const matches = typed === project.name;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!matches) return;
    const ok = await run(
      () =>
        api.DELETE("/api/v1/projects/{projectId}", {
          params: { path: { projectId: project.id }, query: { confirm_name: typed } },
        }),
      false,
    );
    if (ok) {
      // Leave the project's pages first: refreshing them now would show it
      // as not found for a moment.
      onClose();
      onDeleted?.();
      void refresh();
    }
  }

  return (
    <Dialog open title={`Delete ${project.name}?`} width={400} onClose={onClose}>
      <form className={s.form} onSubmit={submit} noValidate>
        {error && (
          <Notice tone="error" icon="alert">
            {error}
          </Notice>
        )}
        <Notice tone="error" icon="alert">
          Deletion is permanent and cannot be undone.
        </Notice>
        <p className={s.dialogText}>
          Deleting <span className={s.mono}>{project.name}</span> removes:
        </p>
        <ul className={s.dialogList}>
          <li>Members and their roles</li>
          <li>Uploaded code</li>
          <li>Scans, findings and reports</li>
        </ul>
        <p className={s.dialogText}>Audit log entries about this project are kept.</p>
        <label className={s.field}>
          <span>
            Type <strong className={s.confirmName}>{project.name}</strong> to confirm
          </span>
          <input
            className={cx(ui.input, s.nameInput, matches && s.matched)}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            value={typed}
            onChange={(e) => setTyped(e.target.value)}
          />
          {matches ? (
            <span className={s.nameMatches}>
              <Icon name="check" size={14} />
              Name matches
            </span>
          ) : (
            <span className={s.searchHint}>Type the name exactly as shown.</span>
          )}
        </label>
        <div className={s.buttons}>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" variant="danger" icon="cross" disabled={!matches || busy}>
            Delete project
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

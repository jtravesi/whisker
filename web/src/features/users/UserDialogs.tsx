import { useQueryClient } from "@tanstack/react-query";
import { useState, type FormEvent, type ReactNode } from "react";

import { api } from "../../api/client.ts";
import { Dialog } from "../../components/Dialog.tsx";
import { Button, Field, Notice } from "../../components/ui.tsx";
import { lockTime, type User } from "./format.ts";
import s from "./UserDialogs.module.css";

export type DialogState =
  | { kind: "create" }
  | { kind: "created"; username: string; password: string }
  | { kind: "role" | "disable" | "enable" | "resetMfa" | "unlock"; user: User }
  | { kind: "passwordReset"; user: User; password: string }
  | null;

export const USERS_KEY = ["users"] as const;

// Server error codes shown inside the dialogs, in the designs' tone.
const ERRORS: Record<string, string> = {
  username_taken: "That username is already taken.",
  self_lockout: "You can't do this on your own account.",
  last_mfa_admin: "At least one active admin with two-factor authentication must remain.",
  "not found": "This user no longer exists.",
};

function errorText(body: unknown): string {
  const code = typeof body === "object" && body && "error" in body ? String(body.error) : "";
  return ERRORS[code] ?? "The change could not be saved. Try again.";
}

const ROLE_HINTS = {
  user: "Sees only projects they are a member of.",
  admin: "Manages users and all projects.",
} as const;

/** The admin dialogs of the Users screen (design: UsersDialogs). */
export function UserDialogs({
  state,
  onChange,
}: {
  state: DialogState;
  onChange: (s: DialogState) => void;
}) {
  const qc = useQueryClient();
  const close = () => onChange(null);
  const refresh = () => void qc.invalidateQueries({ queryKey: USERS_KEY });

  if (!state) return null;
  switch (state.kind) {
    case "create":
      return (
        <CreateDialog
          onClose={close}
          onCreated={(username, password) => {
            refresh();
            onChange({ kind: "created", username, password });
          }}
        />
      );
    case "created":
      return (
        <SecretDialog
          title="User created"
          label="Temporary password"
          password={state.password}
          onClose={close}
          intro={
            <Notice tone="success" icon="check">
              {state.username} can now sign in with this temporary password.
            </Notice>
          }
        />
      );
    case "passwordReset":
      return (
        <SecretDialog
          title={`Password reset for ${state.user.username}`}
          label="New temporary password"
          password={state.password}
          onClose={close}
          intro={
            <p className={s.text}>
              {state.user.username} is signed out everywhere. Give them this temporary password
              through a safe channel.
            </p>
          }
        />
      );
    case "role":
      return <RoleDialog user={state.user} onClose={close} onDone={refresh} />;
    case "disable": {
      const u = state.user.username;
      return (
        <ConfirmDialog
          title={`Disable ${u}?`}
          confirm="Disable"
          icon="ban"
          danger
          path="/api/v1/users/{id}/disable"
          user={state.user}
          onClose={close}
          onDone={refresh}
        >
          {u} is signed out everywhere and cannot sign in until an admin enables the account again.
          Their findings and comments are kept.
        </ConfirmDialog>
      );
    }
    case "enable": {
      const u = state.user.username;
      return (
        <ConfirmDialog
          title={`Enable ${u}?`}
          confirm="Enable"
          path="/api/v1/users/{id}/enable"
          user={state.user}
          onClose={close}
          onDone={refresh}
        >
          {u} can sign in again with their current password and MFA.
        </ConfirmDialog>
      );
    }
    case "resetMfa": {
      const u = state.user.username;
      return (
        <ConfirmDialog
          title={`Reset MFA for ${u}?`}
          confirm="Reset MFA"
          icon="refresh"
          danger
          path="/api/v1/users/{id}/reset-mfa"
          user={state.user}
          onClose={close}
          onDone={refresh}
        >
          {u}’s authenticator is removed and {u} is signed out. A new one is set up at next sign-in.
        </ConfirmDialog>
      );
    }
    case "unlock": {
      const u = state.user.username;
      return (
        <ConfirmDialog
          title={`Unlock ${u}?`}
          confirm="Unlock"
          icon="lock"
          path="/api/v1/users/{id}/unlock"
          user={state.user}
          onClose={close}
          onDone={refresh}
        >
          {u} is locked until {lockTime(state.user.locked_until)} after too many failed sign-ins.
          Unlocking allows a new attempt now.
        </ConfirmDialog>
      );
    }
  }
}

function RoleOption({
  role,
  checked,
  name,
  hint,
  onSelect,
}: {
  role: "user" | "admin";
  checked: boolean;
  name: string;
  hint: string;
  onSelect: () => void;
}) {
  return (
    <label className={s.option}>
      <input type="radio" name={name} checked={checked} onChange={onSelect} />
      <span className={s.optionText}>
        <span className={s.optionTitle}>{role === "admin" ? "Admin" : "User"}</span>
        <span className={s.optionHint}>{hint}</span>
      </span>
    </label>
  );
}

function CreateDialog({
  onClose,
  onCreated,
}: {
  onClose: () => void;
  onCreated: (username: string, password: string) => void;
}) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [role, setRole] = useState<"user" | "admin">("user");
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);
  const valid = /^[a-z0-9._-]{3,64}$/.test(username);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!valid) {
      setError("Use 3 to 64 lowercase letters, digits, dots, dashes or underscores.");
      return;
    }
    setBusy(true);
    try {
      const { data, error: err } = await api.POST("/api/v1/users", {
        body: {
          username,
          global_role: role,
          ...(displayName.trim() ? { display_name: displayName.trim() } : {}),
        },
      });
      if (data) onCreated(data.user.username, data.temporary_password);
      else setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open title="New user" onClose={onClose}>
      <form className={s.form} onSubmit={submit} noValidate>
        {error && (
          <Notice tone="error" icon="alert">
            {error}
          </Notice>
        )}
        <Field
          label="Username"
          hint="Lowercase letters, digits, dot, dash. Cannot be changed later."
          autoComplete="off"
          autoCapitalize="none"
          spellCheck={false}
          value={username}
          onChange={(e) => setUsername(e.target.value.toLowerCase())}
          required
        />
        <Field
          label="Display name"
          value={displayName}
          maxLength={128}
          onChange={(e) => setDisplayName(e.target.value)}
        />
        <fieldset className={s.group}>
          <legend className={s.legend}>Global role</legend>
          <RoleOption
            role="user"
            name="create-role"
            checked={role === "user"}
            hint={ROLE_HINTS.user}
            onSelect={() => setRole("user")}
          />
          <RoleOption
            role="admin"
            name="create-role"
            checked={role === "admin"}
            hint={`${ROLE_HINTS.admin} MFA required.`}
            onSelect={() => setRole("admin")}
          />
        </fieldset>
        <div className={s.buttons}>
          <Button variant="ghost" onClick={onClose}>
            Cancel
          </Button>
          <Button type="submit" disabled={busy}>
            Create user
          </Button>
        </div>
      </form>
    </Dialog>
  );
}

function SecretDialog({
  title,
  label,
  password,
  intro,
  onClose,
}: {
  title: string;
  label: string;
  password: string;
  intro: ReactNode;
  onClose: () => void;
}) {
  return (
    <Dialog open title={title} onClose={onClose}>
      {intro}
      <div className={s.secretBlock}>
        <span className={s.secretLabel} id="secret-label">
          {label}
        </span>
        <div className={s.secretRow}>
          <code className={s.secret} aria-labelledby="secret-label">
            {password}
          </code>
          <Button
            variant="secondary"
            icon="copy"
            onClick={() => void navigator.clipboard?.writeText(password)}
          >
            Copy
          </Button>
        </div>
      </div>
      <Notice tone="warning" icon="alert">
        Copy it now: it will not be shown again. The user must change it at first sign-in.
      </Notice>
      <div className={s.buttons}>
        <Button onClick={onClose}>Done</Button>
      </div>
    </Dialog>
  );
}

function RoleDialog({
  user,
  onClose,
  onDone,
}: {
  user: User;
  onClose: () => void;
  onDone: () => void;
}) {
  const [role, setRole] = useState(user.global_role);
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (role === user.global_role) {
      onClose();
      return;
    }
    setBusy(true);
    try {
      const { data, error: err } = await api.PATCH("/api/v1/users/{id}", {
        params: { path: { id: user.id } },
        body: { global_role: role },
      });
      if (data) {
        onDone();
        onClose();
      } else setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open title={`Change role for ${user.username}`} onClose={onClose}>
      <form className={s.form} onSubmit={submit} noValidate>
        {error && (
          <Notice tone="error" icon="alert">
            {error}
          </Notice>
        )}
        <fieldset className={s.group}>
          {/* The design shows no heading here; screen readers still get one. */}
          <legend className={s.srLegend}>Global role</legend>
          <RoleOption
            role="user"
            name="change-role"
            checked={role === "user"}
            hint={ROLE_HINTS.user}
            onSelect={() => setRole("user")}
          />
          <RoleOption
            role="admin"
            name="change-role"
            checked={role === "admin"}
            hint={`${ROLE_HINTS.admin} ${user.username} will have to set up MFA at next sign-in.`}
            onSelect={() => setRole("admin")}
          />
        </fieldset>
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

type ActionPath =
  | "/api/v1/users/{id}/disable"
  | "/api/v1/users/{id}/enable"
  | "/api/v1/users/{id}/reset-mfa"
  | "/api/v1/users/{id}/unlock";

function ConfirmDialog({
  title,
  confirm,
  icon,
  danger = false,
  path,
  user,
  onClose,
  onDone,
  children,
}: {
  title: string;
  confirm: string;
  icon?: "ban" | "refresh" | "lock";
  danger?: boolean;
  path: ActionPath;
  user: User;
  onClose: () => void;
  onDone: () => void;
  children: ReactNode;
}) {
  const [error, setError] = useState("");
  const [busy, setBusy] = useState(false);

  async function run() {
    setBusy(true);
    try {
      const { data, error: err } = await api.POST(path, { params: { path: { id: user.id } } });
      if (data) {
        onDone();
        onClose();
      } else setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open title={title} onClose={onClose}>
      {error && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <p className={s.text}>{children}</p>
      <div className={s.buttons}>
        <Button variant="ghost" onClick={onClose}>
          Cancel
        </Button>
        <Button
          variant={danger ? "danger" : "primary"}
          {...(icon ? { icon } : {})}
          disabled={busy}
          onClick={() => void run()}
        >
          {confirm}
        </Button>
      </div>
    </Dialog>
  );
}

/** Resets the password straight from the row menu, then shows it once
 * (design: "Reset password, then shown once"). */
export async function resetPassword(user: User): Promise<{ password: string } | { error: string }> {
  const { data, error } = await api.POST("/api/v1/users/{id}/reset-password", {
    params: { path: { id: user.id } },
  });
  return data ? { password: data.temporary_password } : { error: errorText(error) };
}

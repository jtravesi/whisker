import { useRef, useState, type FormEvent } from "react";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { Button, cx, Field, Notice, SrOnly, ui } from "../components/ui.tsx";
import { checkPassword } from "./passwordRules.ts";
import s from "./PasswordForm.module.css";

// Messages for server error codes (POST /auth/password). The designs show
// the field-error pattern; these texts follow it for the cases they omit.
type FieldName = "current" | "next" | "confirm";
type FieldError = { field: FieldName; text: string };

const SERVER_ERRORS: Record<string, FieldError> = {
  invalid_credentials: { field: "current", text: "The current password is not correct." },
  same_as_current: { field: "next", text: "Choose a password different from the current one." },
  too_short: { field: "next", text: "Use 12 to 128 characters." },
  too_long: { field: "next", text: "Use 12 to 128 characters." },
  same_as_username: { field: "next", text: "Use a password different from your username." },
};

export function PasswordForm({
  username,
  variant,
  onChanged,
}: {
  username: string;
  /** forced: after an admin reset (PasswordForced); account: voluntary (Account). */
  variant: "forced" | "account";
  onChanged: () => void;
}) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [confirm, setConfirm] = useState("");
  const [fieldError, setFieldError] = useState<FieldError | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const currentRef = useRef<HTMLInputElement>(null);
  const nextRef = useRef<HTMLInputElement>(null);
  const confirmRef = useRef<HTMLInputElement>(null);

  const rules = checkPassword(username, next, confirm);
  const mismatch = confirm.length > 0 && next !== confirm;

  /** The first problem to fix before sending, or null when ready. */
  function localError(): FieldError | null {
    if (!current) {
      return {
        field: "current",
        text:
          variant === "forced" ? "Enter the temporary password." : "Enter your current password.",
      };
    }
    if (!rules.length) return { field: "next", text: "Use 12 to 128 characters." };
    if (!rules.notUsername)
      return { field: "next", text: "Use a password different from your username." };
    if (!rules.match) return { field: "confirm", text: "Passwords do not match." };
    return null;
  }

  function showError(err: FieldError) {
    setFieldError(err);
    const ref = { current: currentRef, next: nextRef, confirm: confirmRef }[err.field];
    ref.current?.focus();
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setDone(false);
    // Never fail silently: point at the field to fix (it was a dead button).
    const local = localError();
    if (local) {
      showError(local);
      return;
    }
    setBusy(true);
    setFieldError(null);
    try {
      const { error, response } = await api.POST("/api/v1/auth/password", {
        body: { current_password: current, new_password: next },
      });
      if (response.status === 204) {
        setCurrent("");
        setNext("");
        setConfirm("");
        setDone(true);
        onChanged();
        return;
      }
      const known = error ? SERVER_ERRORS[error.error] : undefined;
      if (known?.field !== "next") setCurrent("");
      showError(
        known ?? { field: "current", text: "The password could not be changed. Try again." },
      );
    } finally {
      setBusy(false);
    }
  }

  const currentField = (
    <Field
      ref={currentRef}
      label={variant === "forced" ? "Temporary password" : "Current password"}
      type="password"
      autoComplete="current-password"
      value={current}
      onChange={(e) => {
        setCurrent(e.target.value);
        if (fieldError?.field === "current") setFieldError(null);
      }}
      error={fieldError?.field === "current" ? fieldError.text : undefined}
      required
    />
  );
  const nextField = (
    <Field
      ref={nextRef}
      label="New password"
      type="password"
      autoComplete="new-password"
      value={next}
      onChange={(e) => {
        setNext(e.target.value);
        if (fieldError?.field !== "current") setFieldError(null);
      }}
      error={fieldError?.field === "next" ? fieldError.text : undefined}
      required
    />
  );
  const confirmField = (
    <Field
      ref={confirmRef}
      label="Confirm new password"
      type="password"
      autoComplete="new-password"
      value={confirm}
      onChange={(e) => {
        setConfirm(e.target.value);
        if (fieldError?.field === "confirm") setFieldError(null);
      }}
      error={mismatch || fieldError?.field === "confirm" ? "Passwords do not match." : undefined}
      required
    />
  );

  // Not for people: it tells password managers which saved entry the new
  // password belongs to. Visually hidden, as some skip display: none.
  const usernameField = (
    <input
      className={ui.srOnly}
      type="text"
      name="username"
      autoComplete="username"
      value={username}
      readOnly
      tabIndex={-1}
      aria-hidden="true"
    />
  );

  const ruleList = (
    <ul className={s.rules} aria-label="Password rules">
      <Rule met={rules.length}>12 to 128 characters</Rule>
      <Rule met={rules.notUsername}>Different from your username</Rule>
      <Rule met={rules.match}>Both passwords match</Rule>
    </ul>
  );

  if (variant === "forced") {
    return (
      <form className={s.form} onSubmit={submit} noValidate>
        {usernameField}
        {currentField}
        {nextField}
        {confirmField}
        {ruleList}
        <Button type="submit" full disabled={busy}>
          Change password and continue
        </Button>
      </form>
    );
  }
  return (
    <form className={s.form} onSubmit={submit} noValidate>
      {usernameField}
      {done && (
        <Notice tone="success" icon="check">
          Password changed.
        </Notice>
      )}
      <div className={s.grid}>
        {currentField}
        {nextField}
        {confirmField}
      </div>
      {ruleList}
      <div className={s.actions}>
        <Button type="submit" disabled={busy}>
          Change password
        </Button>
        <span className={s.note}>Other sessions are signed out after a change.</span>
      </div>
    </form>
  );
}

function Rule({ met, children }: { met: boolean; children: string }) {
  return (
    <li className={cx(s.rule, met && s.met)}>
      <Icon name={met ? "check" : "cross"} size={15} />
      <span>
        {children}
        <SrOnly>{met ? " (met)" : " (not met)"}</SrOnly>
      </span>
    </li>
  );
}

import { useRef, useState, type FormEvent } from "react";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { Button, cx, Field, SrOnly } from "../components/ui.tsx";
import { allMet, checkPassword } from "./passwordRules.ts";
import s from "./PasswordForm.module.css";

// Messages for server error codes (POST /auth/password). The designs show
// the field-error pattern; these texts follow it for the cases they omit.
const SERVER_ERRORS: Record<string, { field: "current" | "next"; text: string }> = {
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
  const [serverError, setServerError] = useState<{
    field: "current" | "next";
    text: string;
  } | null>(null);
  const [busy, setBusy] = useState(false);
  const [done, setDone] = useState(false);
  const currentRef = useRef<HTMLInputElement>(null);

  const rules = checkPassword(username, next, confirm);
  const mismatch = confirm.length > 0 && next !== confirm;

  async function submit(e: FormEvent) {
    e.preventDefault();
    setDone(false);
    if (!current || !allMet(rules)) return;
    setBusy(true);
    setServerError(null);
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
      setServerError(
        known ?? { field: "current", text: "The password could not be changed. Try again." },
      );
      if (known?.field !== "next") {
        setCurrent("");
        currentRef.current?.focus();
      }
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
      onChange={(e) => setCurrent(e.target.value)}
      error={serverError?.field === "current" ? serverError.text : undefined}
      required
    />
  );
  const nextField = (
    <Field
      label="New password"
      type="password"
      autoComplete="new-password"
      value={next}
      onChange={(e) => setNext(e.target.value)}
      error={serverError?.field === "next" ? serverError.text : undefined}
      required
    />
  );
  const confirmField = (
    <Field
      label="Confirm new password"
      type="password"
      autoComplete="new-password"
      value={confirm}
      onChange={(e) => setConfirm(e.target.value)}
      error={mismatch ? "Passwords do not match." : undefined}
      required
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
      <SrOnly>
        <span role="status">{done ? "Password changed." : ""}</span>
      </SrOnly>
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

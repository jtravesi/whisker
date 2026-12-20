import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useRef, useState, type FormEvent } from "react";
import { Navigate, useNavigate, useSearchParams } from "react-router";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { Logo } from "../components/Logo.tsx";
import { Button, cx, Field, Notice, ui } from "../components/ui.tsx";
import {
  clearSessionExpired,
  homeFor,
  lastUsername,
  signedIn,
  useCurrentUser,
} from "../session/session.ts";
import s from "./LoginPage.module.css";

/**
 * Sign-in (designs: Login, LoginStates). States: default, failed attempt
 * (one generic message, password cleared and focused), MFA step (username
 * and password locked, code requested) and session expired.
 */
export function LoginPage() {
  const me = useCurrentUser();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [params] = useSearchParams();
  const expired = params.get("expired") === "1";

  const [username, setUsername] = useState(() => (expired ? lastUsername() : ""));
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [step, setStep] = useState<"credentials" | "code">("credentials");
  const [failed, setFailed] = useState(false);
  const [showExpired, setShowExpired] = useState(expired);
  const [busy, setBusy] = useState(false);
  const usernameRef = useRef<HTMLInputElement>(null);
  const passwordRef = useRef<HTMLInputElement>(null);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => clearSessionExpired(), []);

  useEffect(() => {
    if (step === "code") codeRef.current?.focus();
    else if (username) passwordRef.current?.focus();
    else usernameRef.current?.focus();
    // Focus follows the step only.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step]);

  if (me.data) return <Navigate to={homeFor(me.data)} replace />;

  function reset() {
    setStep("credentials");
    setPassword("");
    setCode("");
    setFailed(false);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    // Nothing to send yet: move to the empty field rather than ignore the click.
    if (!username) return usernameRef.current?.focus();
    if (!password) return passwordRef.current?.focus();
    if (step === "code" && code.length !== 6) return codeRef.current?.focus();
    setBusy(true);
    setShowExpired(false);
    try {
      const { data, error } = await api.POST("/api/v1/auth/login", {
        body: { username, password, ...(step === "code" ? { code } : {}) },
      });
      if (data) {
        signedIn(qc, data.user);
        void navigate(homeFor(data.user), { replace: true });
        return;
      }
      if (step === "credentials" && error && "error" in error && error.error === "mfa_required") {
        setFailed(false);
        setStep("code");
        return;
      }
      // Every other failure looks the same (SEC-22): generic message,
      // back to the credentials step with the password cleared.
      setFailed(true);
      setStep("credentials");
      setPassword("");
      setCode("");
      passwordRef.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  const locked = step === "code";
  return (
    <div className={s.page}>
      <div className={cx(ui.card, s.card)}>
        <div className={s.head}>
          <Logo size={44} wordmark={false} />
          <h1 className={s.title}>Sign in to whisker</h1>
        </div>
        <form className={s.form} onSubmit={submit} noValidate>
          {failed && (
            <Notice tone="error" icon="alert">
              Invalid username, password or code.
            </Notice>
          )}
          {showExpired && (
            <Notice tone="info" icon="clock">
              Your session expired. Sign in again.
            </Notice>
          )}
          <Field
            ref={usernameRef}
            label="Username"
            autoComplete="username"
            autoCapitalize="none"
            spellCheck={false}
            value={username}
            readOnly={locked}
            onChange={(e) => setUsername(e.target.value)}
            required
          />
          <Field
            ref={passwordRef}
            label="Password"
            type="password"
            autoComplete="current-password"
            value={password}
            readOnly={locked}
            onChange={(e) => setPassword(e.target.value)}
            required
          />
          {locked && (
            <Field
              ref={codeRef}
              label="Authentication code"
              hint="Enter the 6-digit code from your authenticator app."
              mono
              inputMode="numeric"
              autoComplete="one-time-code"
              placeholder="000000"
              maxLength={6}
              value={code}
              onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
              required
            />
          )}
          <Button type="submit" full disabled={busy}>
            {locked ? "Verify and sign in" : "Sign in"}
          </Button>
          {locked && (
            <button type="button" className={s.switch} onClick={reset}>
              Use a different account
            </button>
          )}
        </form>
        <hr className={ui.divider} />
        <p className={s.note}>
          <Icon name="lock" size={15} />
          <span>
            No self sign-up: ask an administrator for an account. Too many failed attempts
            temporarily lock the account.
          </span>
        </p>
      </div>
    </div>
  );
}

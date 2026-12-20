import { useQueryClient } from "@tanstack/react-query";
import { useEffect, useState, type FormEvent } from "react";
import { useLocation } from "react-router";

import { api } from "../api/client.ts";
import { Dialog } from "../components/Dialog.tsx";
import { Icon } from "../components/icons.tsx";
import { Button, Chip, cx, Field, ui } from "../components/ui.tsx";
import { MfaEnrollment } from "../features/MfaEnrollment.tsx";
import { PasswordForm } from "../features/PasswordForm.tsx";
import { ME_KEY, type CurrentUser } from "../session/session.ts";
import s from "./AccountPage.module.css";

/** Account page (design: Account): profile, password and MFA. */
export function AccountPage({ user }: { user: CurrentUser }) {
  const qc = useQueryClient();
  const refresh = () => void qc.invalidateQueries({ queryKey: ME_KEY });
  const { hash } = useLocation();

  // User menu links point at #profile, #password and #mfa.
  useEffect(() => {
    if (hash) document.getElementById(hash.slice(1))?.scrollIntoView({ block: "start" });
  }, [hash]);

  return (
    <>
      <h1 className={s.title}>Account</h1>

      <section id="profile" className={s.section} aria-labelledby="profile-title">
        <div className={s.intro}>
          <h2 id="profile-title">Profile</h2>
        </div>
        <div className={cx(ui.card, s.card)}>
          <div className={s.profile}>
            <div className={s.item}>
              <span className={s.label}>Display name</span>
              <span className={s.value}>{user.display_name || "—"}</span>
            </div>
            <div className={s.item}>
              <span className={s.label}>Username</span>
              <span className={cx(s.value, s.mono)}>{user.username}</span>
            </div>
            <div className={s.item}>
              <span className={s.label}>Global role</span>
              <span className={s.value}>
                {user.global_role === "admin" ? (
                  <Chip tone="accent" icon="star">
                    Admin
                  </Chip>
                ) : (
                  <Chip tone="neutral">User</Chip>
                )}
              </span>
            </div>
          </div>
          <span className={s.small}>Name, username and role are managed by an administrator.</span>
        </div>
      </section>

      <section id="password" className={s.section} aria-labelledby="password-title">
        <div className={s.intro}>
          <h2 id="password-title">Password</h2>
        </div>
        <div className={cx(ui.card, s.card)}>
          <PasswordForm username={user.username} variant="account" onChanged={refresh} />
        </div>
      </section>

      <section id="mfa" className={s.section} aria-labelledby="mfa-title">
        <div className={s.intro}>
          <h2 id="mfa-title">Two-factor authentication</h2>
          <p>TOTP with an authenticator app.</p>
        </div>
        <div className={s.mfaGrid}>
          <MfaCard user={user} onChange={refresh} />
        </div>
      </section>
    </>
  );
}

function MfaCard({ user, onChange }: { user: CurrentUser; onChange: () => void }) {
  const [enrolling, setEnrolling] = useState(false);

  if (!user.mfa_enabled) {
    return (
      <div className={cx(ui.card, s.mfaCard)}>
        <span>
          <Chip tone="neutral" icon="cross">
            Off
          </Chip>
        </span>
        <Button icon="shield" onClick={() => setEnrolling(true)}>
          Turn on
        </Button>
        <Dialog
          open={enrolling}
          title="Set up two-factor authentication"
          width={520}
          onClose={() => setEnrolling(false)}
        >
          <MfaEnrollment
            onEnrolled={() => {
              setEnrolling(false);
              onChange();
            }}
          />
        </Dialog>
      </div>
    );
  }

  if (user.global_role === "admin") {
    return (
      <div className={cx(ui.card, s.mfaCard)}>
        <span>
          <Chip tone="success" icon="check">
            On
          </Chip>
        </span>
        <p className={s.text}>Admins must keep two-factor authentication on.</p>
        <div className={s.stack}>
          <Button variant="danger" disabled aria-describedby="mfa-admin-reason">
            Turn off
          </Button>
          <span id="mfa-admin-reason" className={s.reason}>
            <Icon name="info" size={14} />
            Not available for admins.
          </span>
        </div>
      </div>
    );
  }

  return <DisableMfa onDone={onChange} />;
}

function DisableMfa({ onDone }: { onDone: () => void }) {
  const [password, setPassword] = useState("");
  const [code, setCode] = useState("");
  const [wrong, setWrong] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!password || code.length !== 6) {
      setWrong(true);
      return;
    }
    setBusy(true);
    try {
      const { response } = await api.POST("/api/v1/auth/mfa/disable", { body: { password, code } });
      if (response.status === 204) {
        onDone();
        return;
      }
      setWrong(true);
      setPassword("");
      setCode("");
    } finally {
      setBusy(false);
    }
  }

  return (
    <form className={cx(ui.card, s.mfaCard)} onSubmit={submit} noValidate>
      <span>
        <Chip tone="success" icon="check">
          On
        </Chip>
      </span>
      <p className={s.text}>To turn it off, confirm with your password and a current code.</p>
      <div className={s.stack}>
        <Field
          label="Password"
          type="password"
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
        />
        <Field
          label="Current code"
          mono
          inputMode="numeric"
          autoComplete="one-time-code"
          placeholder="000000"
          maxLength={6}
          value={code}
          onChange={(e) => setCode(e.target.value.replace(/\D/g, ""))}
          error={wrong ? "Password or code is not correct." : undefined}
        />
        <div className={s.row}>
          <Button type="submit" variant="danger" disabled={busy}>
            Turn off
          </Button>
          <Button
            variant="ghost"
            onClick={() => {
              setPassword("");
              setCode("");
              setWrong(false);
            }}
          >
            Cancel
          </Button>
        </div>
      </div>
    </form>
  );
}

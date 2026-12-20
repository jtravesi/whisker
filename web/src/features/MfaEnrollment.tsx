import { QRCodeSVG } from "qrcode.react";
import { useEffect, useRef, useState, type FormEvent } from "react";

import { api } from "../api/client.ts";
import { Button, Field, Notice } from "../components/ui.tsx";
import s from "./MfaEnrollment.module.css";

/** Groups a base32 key in blocks of four, as in the design. */
export function formatKey(secret: string): string {
  return secret.replace(/(.{4})/g, "$1 ").trim();
}

/**
 * TOTP enrollment steps (design: MfaRequired). Starts the setup on mount;
 * the secret is shown once and never stored in the browser.
 */
export function MfaEnrollment({ onEnrolled }: { onEnrolled: () => void }) {
  const [setup, setSetup] = useState<{ secret: string; otpauth_uri: string } | null>(null);
  const [failed, setFailed] = useState(false);
  const [code, setCode] = useState("");
  const [wrong, setWrong] = useState(false);
  const [busy, setBusy] = useState(false);
  const started = useRef(false);
  const codeRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    // Once per mount, even under StrictMode's double effect in development:
    // a second setup would replace the pending secret.
    if (started.current) return;
    started.current = true;
    void api.POST("/api/v1/auth/mfa/setup").then(({ data }) => {
      if (data) setSetup(data);
      else setFailed(true);
    });
  }, []);

  async function confirm(e: FormEvent) {
    e.preventDefault();
    if (code.length !== 6) {
      setWrong(true);
      codeRef.current?.focus();
      return;
    }
    setBusy(true);
    try {
      const { response } = await api.POST("/api/v1/auth/mfa/confirm", { body: { code } });
      if (response.status === 204) {
        onEnrolled();
        return;
      }
      setWrong(true);
      codeRef.current?.focus();
    } finally {
      setBusy(false);
    }
  }

  if (failed) {
    return (
      <Notice tone="error" icon="alert">
        Two-factor setup could not start. Reload the page and try again.
      </Notice>
    );
  }
  if (!setup) return null;

  return (
    <div className={s.steps}>
      <div className={s.step}>
        <div className={s.stepHead}>
          <span className={s.num}>1</span>
          Scan this QR code with your app
        </div>
        <div className={s.body}>
          <QRCodeSVG
            value={setup.otpauth_uri}
            size={150}
            marginSize={2}
            className={s.qr}
            title="QR code for your authenticator app"
          />
          <span className={s.help}>
            The code refreshes every 30 seconds in your app. Keep your device clock in sync.
          </span>
        </div>
      </div>
      <div className={s.step}>
        <div className={s.stepHead}>
          <span className={s.num}>2</span>
          Or enter this key manually
        </div>
        <div className={s.key}>
          <code className={s.keyValue} aria-label="Setup key">
            {formatKey(setup.secret)}
          </code>
          <Button
            variant="secondary"
            icon="copy"
            onClick={() => void navigator.clipboard?.writeText(setup.secret)}
          >
            Copy
          </Button>
        </div>
      </div>
      <form className={s.step} onSubmit={confirm} noValidate>
        <div className={s.stepHead}>
          <span className={s.num}>3</span>
          Confirm with a 6-digit code
        </div>
        <div className={s.column}>
          <Field
            ref={codeRef}
            label="Code from your app"
            mono
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="000000"
            maxLength={6}
            value={code}
            onChange={(e) => {
              setCode(e.target.value.replace(/\D/g, ""));
              setWrong(false);
            }}
            error={
              wrong
                ? "That code is not valid. Check the time on your device and try again."
                : undefined
            }
          />
          <Button type="submit" full disabled={busy}>
            Confirm and turn on
          </Button>
        </div>
      </form>
    </div>
  );
}

import { useEffect, useState, type ReactNode } from "react";

import { Icon } from "../../components/icons.tsx";
import { Button, Chip, cx, Field, Notice, ui } from "../../components/ui.tsx";
import { formatDate } from "../projects/format.ts";
import { Select } from "../projects/parts.tsx";
import { DropZone } from "../scans/DropZone.tsx";
import { formatBytes } from "../scans/format.ts";
import { ErrorLine, Option, Section } from "../targets/formParts.tsx";
import { Card, Fact } from "../targets/parts.tsx";
import t from "../targets/targets.module.css";
import { FileBox, SecretField, SentTo, useSecretFile, type Form } from "./fields.tsx";
import {
  certificateState,
  daysText,
  MAX_CERTIFICATE_BYTES,
  METHODS,
  type Settings,
} from "./format.ts";
import {
  hasCertificate,
  seedHasSettings,
  sendsTo,
  takesCode,
  type Again,
  type Draft,
} from "./form.ts";
import s from "./testusers.module.css";
import { canMakeCodes, codeAt, parseSeed, type Algorithm, type TotpSettings } from "./totp.ts";

// The sections that every method shares, and the summary (design: TestUserForm).

/** The code of an authenticator app, for the methods that can type one. */
export function OneTimeCode({ form }: { form: Form }) {
  const { draft, set, errors } = form;
  return (
    <Section
      id="one-time-code"
      title="One-time code · optional"
      hint="For accounts with an authenticator app (TOTP)."
    >
      <Option
        title="This account asks for a one-time code"
        hint="whisker makes the code from the account’s seed."
        checked={draft.totp}
        onChange={(totp) => set({ totp }, "totp", "totp_seed", "steps", "request_body")}
      />
      <ErrorLine>{errors.totp}</ErrorLine>
      {draft.totp && (
        <>
          <SecretField
            form={form}
            label="Seed"
            credential="totp_seed"
            value={draft.seed}
            error={errors.totp_seed}
            hint="The text under the QR code, or the whole otpauth:// address."
            onChange={(seed) => set({ seed }, "totp_seed")}
          />
          {draft.seed && canMakeCodes() && <CurrentCode seed={draft.seed} settings={draft} />}
          {!seedHasSettings(draft) && (
            <details className={s.advanced}>
              <summary>Advanced · only if the app says so</summary>
              <div className={cx(s.two, s.three)}>
                <Select
                  fieldClassName={ui.field}
                  label="Algorithm"
                  value={draft.algorithm}
                  onChange={(e) => set({ algorithm: e.target.value as Algorithm }, "totp")}
                >
                  <option value="SHA1">SHA-1</option>
                  <option value="SHA256">SHA-256</option>
                  <option value="SHA512">SHA-512</option>
                </Select>
                <Select
                  fieldClassName={ui.field}
                  label="Digits"
                  value={draft.digits}
                  onChange={(e) => set({ digits: Number(e.target.value) }, "totp")}
                >
                  <option>6</option>
                  <option>8</option>
                </Select>
                <Select
                  fieldClassName={ui.field}
                  label="Period"
                  value={draft.period}
                  onChange={(e) => set({ period: Number(e.target.value) }, "totp")}
                >
                  <option value={30}>30 s</option>
                  <option value={60}>60 s</option>
                </Select>
              </div>
            </details>
          )}
        </>
      )}
    </Section>
  );
}

/** The code of the seed being typed, worked out here, to compare it with the phone. */
function CurrentCode({ seed, settings }: { seed: string; settings: TotpSettings }) {
  const { algorithm, digits, period } = settings;
  const [code, setCode] = useState("");
  useEffect(() => {
    const parsed = parseSeed(seed, { algorithm, digits, period });
    let current = true;
    const show = () => {
      if (!parsed) return;
      void codeAt(parsed, Date.now()).then((c) => {
        if (current) setCode(c);
      });
    };
    show();
    const timer = parsed && setInterval(show, 1000);
    return () => {
      current = false;
      if (timer) clearInterval(timer);
      setCode("");
    };
  }, [seed, algorithm, digits, period]);
  if (!code) return null;
  const half = code.length / 2;
  return (
    <div className={cx(s.box, s.codeBox)}>
      <Icon name="clock" size={15} />
      <span>
        Current code{" "}
        <span className={s.code} data-testid="current-code">
          {code.slice(0, half)} {code.slice(half)}
        </span>{" "}
        <span className={s.when}>· compare it with the app on your phone</span>
      </span>
    </div>
  );
}

async function inBase64(file: File): Promise<string> {
  const bytes = new Uint8Array(await file.arrayBuffer());
  return btoa(Array.from(bytes, (b) => String.fromCharCode(b)).join(""));
}

const FILES = ".p12 or .pfx, or a .pem with the certificate and its private key.";

/** An option of every method, and all there is in the Client certificate one. */
export function ClientCertificate({ form, again }: { form: Form; again: Again | null }) {
  const { draft, set, errors, target, saved } = form;
  const only = draft.method === "client_certificate";
  const { element, pick, take, problem } = useSecretFile({
    label: "Certificate file",
    accept: ".p12,.pfx,.pem",
    field: "certificate",
    maxBytes: MAX_CERTIFICATE_BYTES,
    read: inBase64,
    onRead: (certificate) => set({ certificate }, "certificate", "certificate_password"),
  });
  const kept = form.kept("certificate");
  const facts = saved?.settings.certificate;
  const wrong = Boolean(errors.certificate ?? errors.certificate_password);
  return (
    <Section
      id="client-certificate"
      title={only ? "Client certificate" : "Client certificate · optional"}
      hint="For applications that ask the browser for a certificate."
    >
      {element}
      {!only && (
        <Option
          title="This application asks for a client certificate"
          hint="Works with any sign-in method."
          checked={draft.usesCertificate}
          onChange={(usesCertificate) =>
            set({ usesCertificate }, "certificate", "certificate_password", "certificate_hosts")
          }
        />
      )}
      {hasCertificate(draft) && (
        <>
          {draft.certificate ? (
            <FileBox
              icon="shield"
              name={draft.certificate.name}
              detail={`${formatBytes(draft.certificate.size)} · ${wrong ? "not saved" : "not saved yet"}`}
              wrong={wrong}
              action="Choose another file"
              onAction={pick}
            />
          ) : kept && facts ? (
            <SavedCertificate
              facts={facts}
              onReplace={pick}
              {...(only ? {} : { onRemove: () => set({ usesCertificate: false }) })}
            />
          ) : (
            <>
              {again && facts && (
                <Notice tone="warning" icon="refresh">
                  {again.why} Upload the certificate again: whisker never sends a saved one to a new
                  host.
                </Notice>
              )}
              <DropZone
                title="Drop the certificate here"
                hint={FILES}
                onPick={pick}
                onFile={take}
              />
            </>
          )}
          <ErrorLine>{problem || errors.certificate}</ErrorLine>
          {draft.certificate && (
            <SecretField
              form={form}
              label="Certificate password · if it has one"
              value={draft.certificatePassword}
              error={errors.certificate_password}
              onChange={(certificatePassword) =>
                set({ certificatePassword }, "certificate_password")
              }
            />
          )}
          <SentTo
            hosts={target.hosts}
            signInHosts={target.sign_in_hosts}
            chosen={draft.certificateHosts}
            error={errors.certificate_hosts}
            onChange={(certificateHosts) => set({ certificateHosts }, "certificate_hosts")}
          />
        </>
      )}
    </Section>
  );
}

function SavedCertificate({
  facts,
  onReplace,
  onRemove,
}: {
  facts: NonNullable<Settings["certificate"]>;
  onReplace: () => void;
  onRemove?: () => void;
}) {
  const expires = facts.expires_at;
  const state = expires ? certificateState(expires) : null;
  return (
    <>
      <div className={cx(s.certificate, state?.kind === "expired" && s.wrong)}>
        <div className={t.facts}>
          <Fact label="Issued to">
            <span className={t.code}>{facts.subject}</span>
          </Fact>
          <Fact label="Issued by">
            <span className={t.code}>{facts.issuer}</span>
          </Fact>
          <Fact label="Expires">
            <span className={s.expires}>
              {expires && formatDate(expires)}
              {state?.kind === "soon" && (
                <Chip tone="warning" icon="clock">
                  Expires in {daysText(state.days)}
                </Chip>
              )}
              {state?.kind === "expired" && (
                <Chip tone="danger" icon="cross">
                  Expired
                </Chip>
              )}
            </span>
          </Fact>
          <Fact label="Key">
            <span className={s.when}>Stored encrypted · cannot be read again</span>
          </Fact>
        </div>
        <div className={t.buttons}>
          <Button variant="secondary" className={t.smallButton} onClick={onReplace}>
            Replace certificate
          </Button>
          {onRemove && (
            <Button variant="ghost" className={t.smallButton} onClick={onRemove}>
              Remove
            </Button>
          )}
        </div>
      </div>
      {state?.kind === "soon" && (
        <Notice tone="warning" icon="clock">
          The certificate expires in {daysText(state.days)}. After that the login test and scans
          cannot start. Ask for a new one and replace it.
        </Notice>
      )}
      {state?.kind === "expired" && expires && (
        <Notice tone="error" icon="alert">
          The certificate expired on {formatDate(expires)}. The login test and gray box scans with
          this test user cannot start until it is replaced.
        </Notice>
      )}
    </>
  );
}

const CHECKS: Record<Draft["check"], { title: string; hint: string; short: string }> = {
  automatic: {
    title: "Automatic",
    hint: "whisker compares the pages before and after signing in. Good for most applications.",
    short: "Automatic",
  },
  signed_in: {
    title: "A text that shows only when signed in",
    hint: "For example “Sign out” on the account page.",
    short: "Text when signed in",
  },
  signed_out: {
    title: "A text that shows only when signed out",
    hint: "For example “Sign in” on the home page.",
    short: "Text when signed out",
  },
};

export function SignedInCheck({ form }: { form: Form }) {
  const { draft, set, errors } = form;
  return (
    <Section
      id="signed-in-check"
      title="How to know it is signed in"
      hint="whisker checks this during the scan too, to sign in again if the session is lost."
    >
      <div className={s.stack} role="radiogroup" aria-label="How to know it is signed in">
        {(Object.keys(CHECKS) as Draft["check"][]).map((key) => (
          <Option
            key={key}
            type="radio"
            name="check"
            title={CHECKS[key].title}
            hint={CHECKS[key].hint}
            checked={draft.check === key}
            onChange={() => set({ check: key }, "check_url", "check_text")}
          />
        ))}
      </div>
      {draft.check !== "automatic" && (
        <div className={s.two}>
          <Field
            label="Page to check"
            className={t.input}
            placeholder="https://"
            maxLength={2048}
            autoComplete="off"
            spellCheck={false}
            value={draft.checkUrl}
            error={errors.check_url}
            onChange={(e) => set({ checkUrl: e.target.value }, "check_url")}
          />
          <Field
            label="Text"
            hint="Exact text, case sensitive."
            maxLength={200}
            autoComplete="off"
            value={draft.checkText}
            error={errors.check_text}
            onChange={(e) => set({ checkText: e.target.value }, "check_text")}
          />
        </div>
      )}
    </Section>
  );
}

export function Summary({ form }: { form: Form }) {
  const { draft, target } = form;
  const hosts = sendsTo(draft, target);
  const row = (label: string, value: ReactNode) => (
    <div className={s.summaryRow}>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </div>
  );
  return (
    <Card title="Summary">
      <dl className={s.summary}>
        {row("Method", METHODS[draft.method].title)}
        {row(
          "Sends credentials to",
          <>
            {draft.method === "recorded_script" && <div>The pages it opens</div>}
            {draft.method !== "recorded_script" && hosts.length === 0 && "—"}
            {hosts.map((h) => (
              <div key={h} className={t.code}>
                {h}
              </div>
            ))}
          </>,
        )}
        {row("One-time code", draft.totp && takesCode(draft.method) ? "Yes" : "No")}
        {row("Client certificate", hasCertificate(draft) ? "Yes" : "No")}
        {row("Signed-in check", CHECKS[draft.check].short)}
      </dl>
    </Card>
  );
}

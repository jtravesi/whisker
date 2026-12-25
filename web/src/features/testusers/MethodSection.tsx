import { useRef, useState, type ReactNode } from "react";

import { api } from "../../api/client.ts";
import { Button, cx, Field, Notice, ui } from "../../components/ui.tsx";
import { errorCode } from "../projects/format.ts";
import { Select } from "../projects/parts.tsx";
import { formatBytes } from "../scans/format.ts";
import { DropZone } from "../scans/DropZone.tsx";
import { useRefreshTargets } from "../targets/api.ts";
import { Add, ErrorLine, Option, Remove, Section } from "../targets/formParts.tsx";
import {
  fieldErrorText as targetFieldText,
  hostText,
  scopeOf,
  targetErrorText,
  type Target,
} from "../targets/format.ts";
import type { Host } from "../targets/scope.ts";
import t from "../targets/targets.module.css";
import {
  CredentialSet,
  FileBox,
  Pick,
  Radios,
  savedOn,
  SecretField,
  SentTo,
  useSecretFile,
} from "./fields.tsx";
import type { Form } from "./fields.tsx";
import {
  expiryText,
  MAX_SCRIPT_BYTES,
  MAX_STEPS,
  MAX_TOKENS,
  METHODS,
  STEP_LABELS,
  tokenExpiry,
  type StepAction,
} from "./format.ts";
import {
  BODIES,
  newStep,
  nextId,
  outsideHost,
  signsInWith,
  tokenKey,
  type StepRow,
  type TokenRow,
} from "./form.ts";
import s from "./testusers.module.css";

/** The section of the form that changes with the method. */
export function MethodSection({ form, projectId }: { form: Form; projectId: string }) {
  const { title, hint } = METHODS[form.draft.method];
  return (
    <Section title={title} hint={hint}>
      {body(form, projectId)}
    </Section>
  );
}

function body(form: Form, projectId: string): ReactNode {
  switch (form.draft.method) {
    case "login_page":
      return <LoginPage form={form} projectId={projectId} />;
    case "login_request":
      return <LoginRequest form={form} projectId={projectId} />;
    case "oauth2":
      return <OAuth form={form} projectId={projectId} />;
    case "http_auth":
      return <HttpAuth form={form} />;
    case "token":
      return <Tokens form={form} />;
    case "recorded_script":
      return <Script form={form} />;
    case "client_certificate":
      return <p className={t.small}>Add the certificate in the Client certificate section.</p>;
  }
}

/** The user name and the password, when the method has them. */
function Account({ form }: { form: Form }) {
  const { draft, set, errors, saved } = form;
  const uses = signsInWith(draft, saved);
  if (!uses.username && !uses.password) return null;
  return (
    <div className={s.two}>
      {uses.username && (
        <Field
          label="User name"
          autoComplete="off"
          spellCheck={false}
          maxLength={256}
          value={draft.username}
          error={errors.username}
          onChange={(e) => set({ username: e.target.value }, "username")}
        />
      )}
      {uses.password && (
        <SecretField
          form={form}
          label="Password"
          credential="password"
          value={draft.password}
          error={errors.password}
          onChange={(password) => set({ password }, "password")}
        />
      )}
    </div>
  );
}

/** A URL that receives credentials. If its host is not the target's, it can be added. */
function UrlField({
  form,
  projectId,
  label,
  field,
  value,
  hint,
  onChange,
}: {
  form: Form;
  projectId: string;
  label: string;
  field: string;
  value: string;
  hint?: string;
  onChange: (value: string) => void;
}) {
  const outside = outsideHost(value, form.target);
  return (
    <>
      <Field
        label={label}
        className={t.input}
        placeholder="https://"
        maxLength={2048}
        autoComplete="off"
        spellCheck={false}
        value={value}
        error={form.errors[field]}
        {...(hint === undefined ? {} : { hint })}
        onChange={(e) => onChange(e.target.value)}
      />
      {outside && (
        <AddSignInHost
          key={hostText(outside)}
          projectId={projectId}
          target={form.target}
          host={outside}
        />
      )}
    </>
  );
}

const NOT_ADDED = "The host was not added. Check your connection and try again.";

/** Offers to add the host of a login URL to the target (design: Login URL outside the target). */
function AddSignInHost({
  projectId,
  target,
  host,
}: {
  projectId: string;
  target: Target;
  host: Host;
}) {
  const refresh = useRefreshTargets();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const authorised = target.authorisation_state === "authorised";
  const text = hostText(host);

  async function add() {
    setBusy(true);
    setError("");
    try {
      const scope = scopeOf(target);
      const { error: err, response } = await api.PUT(
        "/api/v1/projects/{projectId}/targets/{targetId}",
        {
          params: { path: { projectId, targetId: target.id } },
          body: {
            ...scope,
            sign_in_hosts: [...scope.sign_in_hosts, host],
            name: target.name,
            start_url: target.start_url,
            max_requests_per_second: target.max_requests_per_second,
            accept_invalid_certificates: target.accept_invalid_certificates,
            version: target.version,
            end_authorisation: authorised,
          },
        },
      );
      if (!response.ok) {
        const code = errorCode(err);
        const wrong = err && "fields" in err ? err.fields?.[0] : undefined;
        if (wrong) setError(targetFieldText(wrong, text));
        // Someone edited or authorised the target since this page read it.
        else if (code === "target_changed" || code === "scope_widened")
          setError("The target has changed meanwhile. Check what it says now and try again.");
        else setError(targetErrorText(err, NOT_ADDED));
      }
      await refresh();
    } catch {
      setError(NOT_ADDED);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <Notice tone="warning" icon="alert">
        {text} is not one of the target’s hosts. whisker blocks requests to it, so the sign-in would
        fail.
      </Notice>
      <div className={s.box}>
        <span className={s.boxText}>
          <span className={s.boxTitle}>Add it as a sign-in host?</span>
          <span className={t.note}>
            Only sign-in requests go there; it is never crawled or attacked.
            {authorised &&
              " This ends the target’s authorisation until a Manager records it again."}
          </span>
        </span>
        <Button variant="secondary" icon="key" disabled={busy} onClick={() => void add()}>
          Add sign-in host
        </Button>
      </div>
      <ErrorLine>{error}</ErrorLine>
    </>
  );
}

function LoginPage({ form, projectId }: { form: Form; projectId: string }) {
  const { draft, set } = form;
  return (
    <>
      <UrlField
        form={form}
        projectId={projectId}
        label="Login page URL"
        field="login_url"
        value={draft.loginUrl}
        onChange={(loginUrl) => set({ loginUrl }, "login_url")}
      />
      <Account form={form} />
      <Steps form={form} />
    </>
  );
}

/** What the browser does, when it cannot find the fields by itself. */
function Steps({ form }: { form: Form }) {
  const { draft, set, errors } = form;
  const { steps } = draft;
  const change = (id: number, x: Partial<StepRow>) =>
    set(
      { steps: steps.map((r) => (r.id === id ? { ...r, ...x } : r)) },
      "steps",
      "step_values",
      `steps:${id}`,
      `step_values:${id}`,
    );
  const add = (...actions: StepAction[]) =>
    set({ steps: actions.reduce((all, a) => [...all, newStep(all, a)], steps) }, "steps");

  if (steps.length === 0) {
    return (
      <>
        <div className={s.box}>
          <span className={s.boxText}>
            <span className={s.boxTitle}>Steps · optional</span>
            <span className={t.note}>Only if whisker cannot find the fields by itself.</span>
          </span>
          <Button
            variant="secondary"
            icon="plus"
            className={t.smallButton}
            onClick={() => add("username", "password", "click")}
          >
            Add steps
          </Button>
        </div>
        <ErrorLine>{errors.steps}</ErrorLine>
      </>
    );
  }
  return (
    <div className={s.stack} role="group" aria-label="Steps">
      <div className={s.listHead}>
        <span className={s.boxTitle}>Steps</span>
        <span className={t.note}>
          {steps.length} of {MAX_STEPS} · run in order, after the page opens
        </span>
      </div>
      {steps.map((row, i) => (
        <Step
          key={row.id}
          form={form}
          row={row}
          number={i + 1}
          onChange={(x) => change(row.id, x)}
          onRemove={() =>
            set(
              { steps: steps.filter((r) => r.id !== row.id) },
              "steps",
              "step_values",
              `steps:${row.id}`,
              `step_values:${row.id}`,
            )
          }
        />
      ))}
      <ErrorLine>{errors.steps}</ErrorLine>
      <ErrorLine>{errors.step_values}</ErrorLine>
      {!form.kept("step_values") && form.canKeep("step_values") && (
        <span className={t.note}>Leave the values empty to keep the saved ones.</span>
      )}
      <Add label="Add step" disabled={steps.length >= MAX_STEPS} onClick={() => add("click")} />
      <span className={t.note}>Selectors: CSS, such as #otp, or XPath, starting with {"//"}.</span>
    </div>
  );
}

function Step({
  form,
  row,
  number,
  onChange,
  onRemove,
}: {
  form: Form;
  row: StepRow;
  number: number;
  onChange: (x: Partial<StepRow>) => void;
  onRemove: () => void;
}) {
  const wrong = form.errors[`steps:${row.id}`];
  const wrongValue = form.errors[`step_values:${row.id}`];
  const values = form.kept("step_values");
  const id = `step-${row.id}`;
  return (
    <div className={t.row}>
      <div className={s.step}>
        <span className={s.number}>{number}</span>
        <Pick
          label={`Step ${number}`}
          width={190}
          value={row.action}
          onChange={(e) => onChange({ action: e.target.value as StepAction })}
        >
          {Object.entries(STEP_LABELS).map(([key, text]) => (
            <option key={key} value={key}>
              {text}
            </option>
          ))}
        </Pick>
        {row.action === "enter" ? (
          <span className={t.note}>On the focused field</span>
        ) : row.action === "wait" ? (
          <>
            <input
              type="text"
              inputMode="numeric"
              maxLength={2}
              aria-label={`Seconds of step ${number}`}
              aria-invalid={wrong ? true : undefined}
              aria-describedby={wrong ? id : undefined}
              className={cx(ui.input, s.seconds)}
              value={row.seconds}
              onChange={(e) => onChange({ seconds: e.target.value })}
            />
            <span className={t.note}>seconds</span>
          </>
        ) : (
          <input
            type="text"
            placeholder="CSS selector or XPath"
            aria-label={`Selector of step ${number}`}
            aria-invalid={wrong ? true : undefined}
            aria-describedby={wrong ? id : undefined}
            autoComplete="off"
            spellCheck={false}
            maxLength={500}
            className={cx(ui.input, t.input)}
            value={row.selector}
            onChange={(e) => onChange({ selector: e.target.value })}
          />
        )}
        {row.action === "value" &&
          (values ? (
            <CredentialSet
              what="Value"
              credential={values}
              onReplace={() => form.replace("step_values")}
            />
          ) : (
            <input
              type="password"
              placeholder="Value"
              aria-label={`Value of step ${number}`}
              aria-invalid={wrongValue ? true : undefined}
              aria-describedby={wrongValue ? `${id}-value` : undefined}
              autoComplete="new-password"
              className={ui.input}
              value={row.value}
              onChange={(e) => onChange({ value: e.target.value })}
            />
          ))}
        <Remove label={`Remove step ${number}`} onClick={onRemove} />
      </div>
      <ErrorLine id={id}>{wrong}</ErrorLine>
      <ErrorLine id={`${id}-value`}>{wrongValue}</ErrorLine>
    </div>
  );
}

const MARKS = { "User name": "{{username}}", Password: "{{password}}", Code: "{{code}}" };

function LoginRequest({ form, projectId }: { form: Form; projectId: string }) {
  const { draft, set, errors } = form;
  const text = useRef<HTMLTextAreaElement>(null);

  function insert(mark: string) {
    const el = text.current;
    if (!el) return;
    const [from, to] = [el.selectionStart, el.selectionEnd];
    const next = draft.body.slice(0, from) + mark + draft.body.slice(to);
    set({ body: next }, "request_body", "totp");
    requestAnimationFrame(() => {
      el.focus();
      el.setSelectionRange(from + mark.length, from + mark.length);
    });
  }

  return (
    <>
      <div className={cx(s.two, s.request)}>
        <Select
          fieldClassName={ui.field}
          label="Method"
          value={draft.httpMethod}
          onChange={(e) => set({ httpMethod: e.target.value as "POST" | "PUT" })}
        >
          <option>POST</option>
          <option>PUT</option>
        </Select>
        <div className={s.stack}>
          <UrlField
            form={form}
            projectId={projectId}
            label="Request URL"
            field="request_url"
            value={draft.requestUrl}
            onChange={(requestUrl) => set({ requestUrl }, "request_url")}
          />
        </div>
      </div>
      <UrlField
        form={form}
        projectId={projectId}
        label="Page to open first · optional"
        field="open_first"
        hint="For a CSRF token or a cookie the request needs."
        value={draft.openFirst}
        onChange={(openFirst) => set({ openFirst }, "open_first")}
      />
      <Radios
        legend="Body"
        options={{ form: "Form", json: "JSON" }}
        value={draft.format}
        onChange={(format) =>
          set(
            { format, ...(draft.body === BODIES[draft.format] ? { body: BODIES[format] } : {}) },
            "request_body",
          )
        }
      />
      <textarea
        ref={text}
        aria-label="Body of the request"
        aria-invalid={errors.request_body ? true : undefined}
        aria-describedby={errors.request_body ? "request-body-error" : "request-body-hint"}
        spellCheck={false}
        maxLength={10_000}
        className={cx(ui.input, t.input, s.body)}
        value={draft.body}
        onChange={(e) => set({ body: e.target.value }, "request_body", "totp")}
      />
      <ErrorLine id="request-body-error">{errors.request_body}</ErrorLine>
      <div className={s.listHead}>
        <span className={t.note}>Insert:</span>
        {Object.entries(MARKS).map(([label, mark]) => (
          <Button
            key={mark}
            variant="secondary"
            className={s.small}
            aria-label={`Insert ${label.toLowerCase()}`}
            onClick={() => insert(mark)}
          >
            {label}
          </Button>
        ))}
      </div>
      <span id="request-body-hint" className={t.note}>
        Managers can read this body, so write the marks in it and never a credential.
      </span>
      <Account form={form} />
      <Option
        title="The answer is a token"
        hint="Otherwise whisker keeps the cookies the answer sets."
        checked={draft.answerIsToken}
        onChange={(answerIsToken) => set({ answerIsToken }, "token_location", "token_header")}
      />
      {draft.answerIsToken && (
        <div className={s.two}>
          <Field
            label="Where the token is"
            className={t.input}
            hint="A JSON path in the answer, or a header name."
            autoComplete="off"
            spellCheck={false}
            value={draft.tokenLocation}
            error={errors.token_location}
            onChange={(e) => set({ tokenLocation: e.target.value }, "token_location")}
          />
          <Field
            label="Header that sends it"
            className={t.input}
            autoComplete="off"
            spellCheck={false}
            value={draft.tokenHeader}
            error={errors.token_header}
            onChange={(e) => set({ tokenHeader: e.target.value }, "token_header")}
          />
        </div>
      )}
    </>
  );
}

function OAuth({ form, projectId }: { form: Form; projectId: string }) {
  const { draft, set, errors } = form;
  return (
    <>
      <UrlField
        form={form}
        projectId={projectId}
        label="Token URL"
        field="token_url"
        value={draft.tokenUrl}
        onChange={(tokenUrl) => set({ tokenUrl }, "token_url")}
      />
      <Radios
        legend="Grant"
        options={{ client_credentials: "Client credentials", password: "Password" }}
        value={draft.grant}
        onChange={(grant) => set({ grant }, "username", "password")}
      />
      <div className={s.two}>
        <Field
          label="Client ID"
          className={t.input}
          autoComplete="off"
          spellCheck={false}
          maxLength={256}
          value={draft.clientId}
          error={errors.client_id}
          onChange={(e) => set({ clientId: e.target.value }, "client_id")}
        />
        <SecretField
          form={form}
          label="Client secret"
          credential="client_secret"
          value={draft.clientSecret}
          error={errors.client_secret}
          onChange={(clientSecret) => set({ clientSecret }, "client_secret")}
        />
        <Field
          label="Scopes · optional"
          className={t.input}
          hint="Separated by spaces."
          autoComplete="off"
          spellCheck={false}
          value={draft.scopes}
          error={errors.scopes}
          onChange={(e) => set({ scopes: e.target.value }, "scopes")}
        />
        <Select
          fieldClassName={ui.field}
          label="How the client identifies itself"
          value={draft.clientAuth}
          onChange={(e) => set({ clientAuth: e.target.value as "body" | "basic" })}
        >
          <option value="body">In the request body</option>
          <option value="basic">In an HTTP Basic header</option>
        </Select>
      </div>
      <Account form={form} />
    </>
  );
}

function HttpAuth({ form }: { form: Form }) {
  const { draft, set, errors } = form;
  return (
    <>
      <Select
        fieldClassName={ui.field}
        label="Scheme"
        value={draft.scheme}
        onChange={(e) => set({ scheme: e.target.value as typeof draft.scheme }, "domain")}
      >
        <option value="basic">Basic</option>
        <option value="digest">Digest</option>
        <option value="ntlm">NTLM</option>
      </Select>
      <Account form={form} />
      {draft.scheme === "ntlm" && (
        <Field
          label="Domain · NTLM only"
          className={t.input}
          autoComplete="off"
          spellCheck={false}
          maxLength={256}
          value={draft.domain}
          error={errors.domain}
          onChange={(e) => set({ domain: e.target.value }, "domain")}
        />
      )}
    </>
  );
}

function Tokens({ form }: { form: Form }) {
  const { draft, set, errors, target } = form;
  const { tokens } = draft;
  const change = (id: number, x: Partial<TokenRow>) =>
    set(
      { tokens: tokens.map((r) => (r.id === id ? { ...r, ...x } : r)) },
      "tokens",
      "token_values",
      `tokens:${id}`,
      `token_values:${id}`,
    );
  return (
    <>
      <div className={s.stack} role="group" aria-label="Headers and cookies">
        {tokens.map((row, i) => (
          <Token
            key={row.id}
            form={form}
            row={row}
            number={i + 1}
            onChange={(x) => change(row.id, x)}
            onRemove={() =>
              set(
                { tokens: tokens.filter((r) => r.id !== row.id) },
                "tokens",
                "token_values",
                `tokens:${row.id}`,
                `token_values:${row.id}`,
              )
            }
          />
        ))}
        <ErrorLine>{errors.tokens}</ErrorLine>
        <ErrorLine>{errors.token_values}</ErrorLine>
        <Add
          label="Add header or cookie"
          disabled={tokens.length >= MAX_TOKENS}
          onClick={() =>
            set(
              { tokens: [...tokens, { id: nextId(tokens), kind: "header", name: "", value: "" }] },
              "tokens",
            )
          }
        />
        <span className={t.note}>
          {tokens.length} of {MAX_TOKENS}
        </span>
      </div>
      <SentTo
        hosts={target.hosts}
        chosen={draft.tokenHosts}
        error={errors.token_hosts}
        onChange={(tokenHosts) => set({ tokenHosts }, "token_hosts")}
      />
      <Notice tone="info" icon="refresh">
        whisker cannot renew a pasted token or cookie. When it expires, scans lose the session. Sign
        in by hand, copy a new one and paste it here.
      </Notice>
      <Expiry form={form} />
    </>
  );
}

function Token({
  form,
  row,
  number,
  onChange,
  onRemove,
}: {
  form: Form;
  row: TokenRow;
  number: number;
  onChange: (x: Partial<TokenRow>) => void;
  onRemove: () => void;
}) {
  const key = tokenKey(row);
  const kept = form.kept(key);
  const wrong = form.errors[`tokens:${row.id}`];
  const wrongValue = form.errors[`token_values:${row.id}`];
  const id = `token-${row.id}`;
  const keeps = !kept && !wrongValue && form.canKeep(key);
  return (
    <div className={t.row}>
      <div className={s.step}>
        <Pick
          label={`Kind ${number}`}
          width={120}
          value={row.kind}
          onChange={(e) => onChange({ kind: e.target.value as TokenRow["kind"] })}
        >
          <option value="header">Header</option>
          <option value="cookie">Cookie</option>
        </Pick>
        <input
          type="text"
          placeholder="Name"
          aria-label={`Name ${number}`}
          aria-invalid={wrong ? true : undefined}
          aria-describedby={wrong ? id : undefined}
          autoComplete="off"
          spellCheck={false}
          maxLength={128}
          className={cx(ui.input, t.input, s.tokenName)}
          value={row.name}
          onChange={(e) => onChange({ name: e.target.value })}
        />
        {kept ? (
          <CredentialSet what="Value" credential={kept} onReplace={() => form.replace(key)} />
        ) : (
          <input
            type="password"
            placeholder={row.kind === "header" ? "Value, for example Bearer …" : "Value"}
            aria-label={`Value ${number}`}
            aria-invalid={wrongValue ? true : undefined}
            aria-describedby={wrongValue || keeps ? `${id}-value` : undefined}
            autoComplete="new-password"
            className={ui.input}
            value={row.value}
            onChange={(e) => onChange({ value: e.target.value })}
          />
        )}
        <Remove label={`Remove ${row.kind} ${number}`} onClick={onRemove} />
      </div>
      <ErrorLine id={id}>{wrong}</ErrorLine>
      <ErrorLine id={`${id}-value`}>{wrongValue}</ErrorLine>
      {keeps && (
        <span id={`${id}-value`} className={t.note}>
          Leave it empty to keep the saved one.
        </span>
      )}
    </div>
  );
}

/** When the first of them ends, if any says it. */
function Expiry({ form }: { form: Form }) {
  const saved = form.saved?.settings.token?.items ?? [];
  const known = form.draft.tokens.flatMap((row) => {
    if (row.value) return [{ kind: row.kind, at: tokenExpiry(row.value) }];
    if (!form.canKeep(tokenKey(row))) return [];
    return [{ kind: row.kind, at: saved.find((x) => tokenKey(x) === tokenKey(row))?.expires_at }];
  });
  const first = known
    .filter((x) => x.at !== undefined)
    .sort((a, b) => Date.parse(a.at ?? "") - Date.parse(b.at ?? ""))[0];
  const shown = first ?? known[0];
  if (!shown) return null;
  const { tone, text } = expiryText(shown.at, shown.kind === "cookie" ? "cookie" : "token");
  return (
    <Notice tone={tone} icon="clock">
      {text}
    </Notice>
  );
}

function Script({ form }: { form: Form }) {
  const { draft, set, errors, saved } = form;
  const { element, pick, take, problem } = useSecretFile({
    label: "Script file",
    accept: ".zst,.json",
    field: "script",
    maxBytes: MAX_SCRIPT_BYTES,
    read: (file) => file.text(),
    onRead: (script) => set({ script }, "script"),
  });
  const kept = form.kept("script");
  const facts = saved?.settings.recorded_script;
  const error = errors.script;
  // Something the script does, rather than something that is missing.
  const refused = draft.script !== null && error !== undefined;
  return (
    <>
      {element}
      {draft.script ? (
        <FileBox
          icon="file"
          name={draft.script.name}
          detail={`${formatBytes(draft.script.size)} · ${refused ? "not saved" : "not saved yet"}`}
          wrong={refused}
          action="Choose another file"
          onAction={pick}
        />
      ) : kept && facts ? (
        <FileBox
          icon="file"
          name={facts.file_name ?? "script.zst"}
          detail={`${facts.statements ?? 0} ${facts.statements === 1 ? "statement" : "statements"} · ${savedOn(kept)}`}
          action="Replace file"
          onAction={pick}
        />
      ) : (
        <DropZone
          title="Drop the recorded script here"
          hint={`.zst · up to ${formatBytes(MAX_SCRIPT_BYTES)}`}
          onPick={pick}
          onFile={take}
        />
      )}
      {refused && (
        <Notice tone="error" icon="alert">
          {error}
        </Notice>
      )}
      <ErrorLine>{problem || (refused ? "" : error)}</ErrorLine>
      <span className={t.note}>
        whisker checks every statement before saving. Secrets typed while recording stay in the file
        and are encrypted with it.
      </span>
      <Account form={form} />
    </>
  );
}

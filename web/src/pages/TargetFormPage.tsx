import { useEffect, useId, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Navigate, useNavigate, useParams } from "react-router";

import { api } from "../api/client.ts";
import { Icon } from "../components/icons.tsx";
import { Button, cx, Field, Notice, ui } from "../components/ui.tsx";
import { canManage, errorCode, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { getTarget, SAVED, useRefreshTargets, useTarget } from "../features/targets/api.ts";
import {
  changesText,
  fieldErrorText,
  hostText,
  MAX_HOSTS,
  MAX_SIGN_IN_HOSTS,
  MAX_PATHS,
  scopeOf,
  targetErrorText,
  type FieldError,
  type Target,
  type TargetInput,
} from "../features/targets/format.ts";
import { Card, ScopeView, SignInHosts } from "../features/targets/parts.tsx";
import {
  sameHost,
  startHost,
  tidyHost,
  tidyNumber,
  tidyPath,
  widened,
  type ScopeChange,
} from "../features/targets/scope.ts";
import { WidenDialog } from "../features/targets/TargetDialogs.tsx";
import s from "../features/targets/targets.module.css";

const NOT_SAVED = "The target was not saved. Check your connection and try again.";

/** New target (design: TargetForm). */
export function NewTargetPage() {
  const { project, me } = useProjectContext();
  if (!canManage(project, me) || isArchived(project)) {
    return <Navigate to={`/projects/${project.name}/targets`} replace />;
  }
  return <TargetForm key="new" target={null} onReload={() => undefined} />;
}

/** Edit target (design: TargetForm). */
export function EditTargetPage() {
  const { project, me } = useProjectContext();
  const { targetId = "" } = useParams();
  const query = useTarget(project.id, targetId);
  // The version being edited. A change made by someone else meanwhile only
  // replaces it when the person asks for it.
  const [reloaded, setReloaded] = useState<Target | null>(null);
  const [first, setFirst] = useState<Target | null>(null);
  // Not what the cache had: it may be an older version.
  if (!first && query.data && !query.isFetching) setFirst(query.data);

  if (!canManage(project, me) || isArchived(project)) {
    return <Navigate to={`/projects/${project.name}/targets/${targetId}`} replace />;
  }
  const target = reloaded ?? first;
  if (!target && query.isFetching) return null;
  if (!target) {
    return (
      <Notice tone="error" icon="alert">
        {query.isError
          ? "The target could not be loaded. Reload the page to try again."
          : "This target does not exist."}
      </Notice>
    );
  }
  return (
    <TargetForm key={`${target.id}-${target.version}`} target={target} onReload={setReloaded} />
  );
}

interface HostRow {
  id: number;
  host: string;
  port: string;
  /** As the target has it: while the start URL has the same host, it is one. */
  saved: boolean;
}
interface PathRow {
  id: number;
  path: string;
}
const nextId = (rows: { id: number }[]) => Math.max(-1, ...rows.map((r) => r.id)) + 1;
type PathField = "allowed_paths" | "excluded_paths";

/** What is wrong, by field or by "field:row". */
type Errors = Record<string, string>;
const START_ROW = "hosts:start";

function TargetForm({
  target,
  onReload,
}: {
  target: Target | null;
  onReload: (t: Target) => void;
}) {
  const { project } = useProjectContext();
  const navigate = useNavigate();
  const refresh = useRefreshTargets();
  const list = `/projects/${project.name}/targets`;

  const [name, setName] = useState(target?.name ?? "");
  const [startUrl, setStartUrl] = useState(target?.start_url ?? "");
  const [rows, setRows] = useState<HostRow[]>(() =>
    (target?.hosts ?? []).map((h, id) => ({
      id,
      host: h.host,
      port: String(h.port),
      saved: true,
    })),
  );
  const [signIn, setSignIn] = useState<HostRow[]>(() =>
    (target?.sign_in_hosts ?? []).map((h, id) => ({
      id,
      host: h.host,
      port: String(h.port),
      saved: true,
    })),
  );
  const [paths, setPaths] = useState<Record<PathField, PathRow[]>>(() => ({
    allowed_paths: (target?.allowed_paths ?? []).map((path, id) => ({ id, path })),
    excluded_paths: (target?.excluded_paths ?? []).map((path, id) => ({ id, path })),
  }));
  const [rate, setRate] = useState(String(target?.max_requests_per_second ?? 10));
  const [invalidCerts, setInvalidCerts] = useState(target?.accept_invalid_certificates ?? false);

  const [errors, setErrors] = useState<Errors>({});
  const [failed, setFailed] = useState("");
  const [changed, setChanged] = useState(false);
  const [widening, setWidening] = useState<ScopeChange[] | null>(null);
  const [busy, setBusy] = useState(false);
  // Someone who left while it was being saved is not brought back.
  const shown = useRef(false);
  useEffect(() => {
    shown.current = true;
    return () => {
      shown.current = false;
    };
  }, []);

  // Rows left empty are not sent. What is sent keeps its row, to know where
  // the errors of the answer go.
  const start = startHost(startUrl);
  // The start URL's host has its own row, which follows the URL. If the URL
  // moves to another host of the target, the one it had stays in the list.
  const hosts = rows.filter(
    (h) => !(h.saved && start && sameHost(tidyHost(h.host, h.port), start)),
  );
  const filledHosts = hosts.filter((h) => h.host.trim() !== "");
  const filledSignIn = signIn.filter((h) => h.host.trim() !== "");
  const filledPaths = (f: PathField) => paths[f].filter((r) => r.path.trim() !== "");
  const scope = {
    hosts: [...(start ? [start] : []), ...filledHosts.map((h) => tidyHost(h.host, h.port))],
    sign_in_hosts: filledSignIn.map((h) => tidyHost(h.host, h.port)),
    allowed_paths: filledPaths("allowed_paths").map((r) => tidyPath(r.path)),
    excluded_paths: filledPaths("excluded_paths").map((r) => tidyPath(r.path)),
  };
  const input: TargetInput = {
    name: name.trim(),
    start_url: startUrl.trim(),
    ...scope,
    max_requests_per_second: tidyNumber(rate),
    accept_invalid_certificates: invalidCerts,
  };
  const changes =
    target?.authorisation_state === "authorised" ? widened(scopeOf(target), scope) : [];
  const added = (kind: ScopeChange["kind"], h: HostRow) =>
    changes.some(
      (c) =>
        c.kind === kind &&
        c.host &&
        h.host.trim() !== "" &&
        sameHost(c.host, tidyHost(h.host, h.port)),
    );
  const wrong = Object.keys(errors).length;

  /** Forgets the errors of what is being corrected. */
  function clear(...keys: string[]) {
    setErrors((e) => Object.fromEntries(Object.entries(e).filter(([k]) => !keys.includes(k))));
  }

  function placeErrors(fields: FieldError[]): Errors {
    const out: Errors = {};
    const hostRows = [...(start ? [START_ROW] : []), ...filledHosts.map((h) => `hosts:${h.id}`)];
    const badUrl = fields.some((f) => f.field === "start_url");
    for (const f of fields) {
      const { field, index } = f;
      let key: string = field;
      let value = "";
      if (field === "hosts") {
        // Without a valid start URL there may be no host yet: one error is enough.
        if (index === undefined && badUrl) continue;
        const host = index === undefined ? undefined : scope.hosts[index];
        if (index !== undefined) key = hostRows[index] ?? field;
        if (host) value = hostText(host);
      } else if (field === "sign_in_hosts" && index !== undefined) {
        const row = filledSignIn[index];
        if (row) key = `${field}:${row.id}`;
        const host = scope.sign_in_hosts[index];
        if (host) value = hostText(host);
      } else if ((field === "allowed_paths" || field === "excluded_paths") && index !== undefined) {
        const row = filledPaths(field)[index];
        if (row) key = `${field}:${row.id}`;
        value = scope[field][index] ?? "";
      }
      out[key] ??= fieldErrorText(f, value);
    }
    return out;
  }

  async function save(endAuthorisation: boolean) {
    setBusy(true);
    setErrors({});
    setFailed("");
    setChanged(false);
    const path = { projectId: project.id };
    try {
      const { data, error } = target
        ? await api.PUT("/api/v1/projects/{projectId}/targets/{targetId}", {
            params: { path: { ...path, targetId: target.id } },
            body: { ...input, version: target.version, end_authorisation: endAuthorisation },
          })
        : await api.POST("/api/v1/projects/{projectId}/targets", {
            params: { path },
            body: input,
          });
      if (data) {
        await refresh();
        if (shown.current) await navigate(`${list}/${data.id}`, { state: SAVED });
        return;
      }
      setWidening(null);
      const code = errorCode(error);
      if (error && "fields" in error && error.fields?.length) setErrors(placeErrors(error.fields));
      else if (error && "widened" in error && error.widened) setWidening(error.widened);
      else if (code === "name_taken")
        setErrors({ name: "Another target of this project has this name." });
      else if (code === "target_changed") setChanged(true);
      else setFailed(targetErrorText(error, NOT_SAVED));
    } catch {
      setWidening(null);
      setFailed(NOT_SAVED);
    } finally {
      setBusy(false);
    }
  }

  async function reload() {
    if (!target) return;
    try {
      const now = await getTarget(project.id, target.id);
      if (now) onReload(now);
      else setFailed(targetErrorText({ error: "not found" }, NOT_SAVED));
    } catch {
      setFailed("The target could not be loaded. Try again.");
    }
  }

  const setHost = (id: number, change: Partial<HostRow>) => {
    setRows((all) => all.map((r) => (r.id === id ? { ...r, ...change, saved: false } : r)));
    clear(`hosts:${id}`, "hosts");
  };

  const setSignInHost = (id: number, change: Partial<HostRow>) => {
    setSignIn((all) => all.map((r) => (r.id === id ? { ...r, ...change } : r)));
    clear(`sign_in_hosts:${id}`, "sign_in_hosts");
  };

  const pathProps = (field: PathField) => {
    const change = (next: (rows: PathRow[]) => PathRow[], ...cleared: string[]) => {
      setPaths((all) => ({ ...all, [field]: next(all[field]) }));
      clear(field, ...cleared);
    };
    return {
      field,
      errors,
      rows: paths[field],
      onAdd: () => change((rows) => [...rows, { id: nextId(rows), path: "" }]),
      onChange: (id: number, path: string) =>
        change((rows) => rows.map((r) => (r.id === id ? { ...r, path } : r)), `${field}:${id}`),
      onRemove: (id: number) => change((rows) => rows.filter((r) => r.id !== id), `${field}:${id}`),
    };
  };

  return (
    <>
      <h2 className={s.pageTitle}>{target ? "Edit target" : "New target"}</h2>
      <div className={s.formColumns}>
        <form
          noValidate
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void save(false);
          }}
        >
          {/* What is being saved, and then confirmed, does not change meanwhile. */}
          <fieldset className={s.form} disabled={busy}>
            <Section
              title="Name and start URL"
              hint="The crawler starts at this URL. Its host is always allowed."
            >
              <Field
                label="Name"
                className={s.input}
                maxLength={64}
                autoComplete="off"
                value={name}
                error={errors.name}
                onChange={(e) => {
                  setName(e.target.value);
                  clear("name");
                }}
              />
              <Field
                label="Start URL"
                className={s.input}
                placeholder="https://"
                maxLength={2048}
                autoComplete="off"
                spellCheck={false}
                value={startUrl}
                error={errors.start_url}
                onChange={(e) => {
                  setStartUrl(e.target.value);
                  clear("start_url", START_ROW, "hosts");
                }}
              />
            </Section>
            <Section title="Allowed hosts" hint="Exact names with their port. No wildcards.">
              {start && (
                <HostInputs
                  host={start.host}
                  port={String(start.port)}
                  note="From the start URL. It cannot be removed."
                  error={errors[START_ROW]}
                />
              )}
              {hosts.map((h) => (
                <HostInputs
                  key={h.id}
                  host={h.host}
                  port={h.port}
                  note={added("host_added", h) ? "New host · widens the scope" : ""}
                  error={errors[`hosts:${h.id}`]}
                  onChange={(change) => setHost(h.id, change)}
                  onRemove={() => {
                    setRows((all) => all.filter((r) => r.id !== h.id));
                    clear(`hosts:${h.id}`, "hosts");
                  }}
                />
              ))}
              <ErrorLine>{errors.hosts}</ErrorLine>
              <Add
                label="Add host"
                disabled={hosts.length + (start ? 1 : 0) >= MAX_HOSTS}
                onClick={() =>
                  setRows((all) => [
                    ...all,
                    { id: nextId(all), host: "", port: String(start?.port ?? 443), saved: false },
                  ])
                }
              />
            </Section>
            <Section
              signIn
              title="Sign-in hosts · optional"
              hint={`Only for signing in, for example a separate login server. Never crawled or attacked. Up to ${MAX_SIGN_IN_HOSTS}, with their port.`}
            >
              {signIn.map((h) => (
                <HostInputs
                  key={h.id}
                  signIn
                  host={h.host}
                  port={h.port}
                  note={added("sign_in_host_added", h) ? "New sign-in host" : ""}
                  error={errors[`sign_in_hosts:${h.id}`]}
                  onChange={(change) => setSignInHost(h.id, change)}
                  onRemove={() => {
                    setSignIn((all) => all.filter((r) => r.id !== h.id));
                    clear(`sign_in_hosts:${h.id}`, "sign_in_hosts");
                  }}
                />
              ))}
              <ErrorLine>{errors.sign_in_hosts}</ErrorLine>
              <Add
                label="Add sign-in host"
                disabled={signIn.length >= MAX_SIGN_IN_HOSTS}
                onClick={() =>
                  setSignIn((all) => [
                    ...all,
                    { id: nextId(all), host: "", port: "443", saved: false },
                  ])
                }
              />
              {changes.some((c) => c.kind === "sign_in_host_added") && (
                <Notice tone="warning" icon="alert">
                  <strong>Adding a sign-in host ends the authorisation.</strong> A Manager records
                  it again before the next scan. A private address also needs an admin’s approval.
                </Notice>
              )}
            </Section>
            <Paths
              title="Allowed paths · optional"
              hint="Empty means the whole host."
              empty="No allowed paths: every path of the allowed hosts may be tested."
              what="allowed path"
              {...pathProps("allowed_paths")}
            />
            <Paths
              title="Excluded paths · optional"
              hint="Never requested, for example /logout or a delete action."
              what="excluded path"
              {...pathProps("excluded_paths")}
            />
            <Section title="Limits">
              <RateField
                value={rate}
                error={errors.max_requests_per_second}
                onChange={(v) => {
                  setRate(v);
                  clear("max_requests_per_second");
                }}
              />
              <label className={s.check}>
                <input
                  type="checkbox"
                  checked={invalidCerts}
                  onChange={(e) => setInvalidCerts(e.target.checked)}
                />
                <span className={s.checkText}>
                  <span className={s.checkTitle}>Accept invalid certificates</span>
                  <span className={s.note}>
                    Off by default. Turn on only for test systems with self-signed certificates.
                  </span>
                </span>
              </label>
            </Section>
            {failed && (
              <Notice tone="error" icon="alert">
                {failed}
              </Notice>
            )}
            {changed && (
              <Notice tone="warning" icon="refresh">
                <strong>Someone else changed this target, so it was not saved.</strong> What you
                wrote is still here.{" "}
                <button type="button" className={s.linkButton} onClick={() => void reload()}>
                  Discard it and load the current version
                </button>
              </Notice>
            )}
            <div className={s.buttons}>
              <Button type="submit" disabled={busy}>
                Save target
              </Button>
              <Button
                variant="secondary"
                onClick={() => void navigate(target ? `${list}/${target.id}` : list)}
              >
                Cancel
              </Button>
            </div>
          </fieldset>
        </form>
        <div className={s.preview}>
          <Card title="Scope preview">
            <ScopeView
              narrow
              scope={scope}
              limits={{
                max_requests_per_second: input.max_requests_per_second,
                accept_invalid_certificates: invalidCerts,
              }}
            />
          </Card>
          <SignInHosts hosts={scope.sign_in_hosts} />
          {wrong > 0 && (
            <Notice tone="error" icon="alert">
              Fix {wrong} {wrong === 1 ? "field" : "fields"} before saving.
            </Notice>
          )}
          {wrong === 0 && changes.length > 0 && (
            <Notice tone="warning" icon="refresh">
              <strong>This change widens the scope</strong> ({changesText(changes)}). Saving ends
              the current authorisation.
            </Notice>
          )}
          {wrong === 0 && changes.length === 0 && target?.authorisation_state !== "authorised" && (
            <Notice tone="info" icon="shield">
              After saving, a Manager records that testing this scope is authorised.
            </Notice>
          )}
        </div>
      </div>
      {widening && target && (
        <WidenDialog
          name={target.name}
          changes={widening}
          busy={busy}
          onClose={() => setWidening(null)}
          onConfirm={() => void save(true)}
        />
      )}
    </>
  );
}

function ErrorLine({ id, children }: { id?: string; children: string | undefined }) {
  if (!children) return null;
  return (
    <span id={id} role="alert" className={ui.fieldError}>
      <Icon name="alert" size={14} />
      {children}
    </span>
  );
}

function Section({
  title,
  hint,
  signIn = false,
  children,
}: {
  title: string;
  hint?: string;
  /** For the hosts used only to sign in. */
  signIn?: boolean;
  children: ReactNode;
}) {
  return (
    <fieldset className={cx(s.card, s.section, signIn && s.signIn)}>
      <legend className={s.sectionTitle}>
        {signIn && <Icon name="key" size={16} />}
        {title}
      </legend>
      {hint && <span className={s.sectionHint}>{hint}</span>}
      {children}
    </fieldset>
  );
}

function Add({
  label,
  disabled,
  onClick,
}: {
  label: string;
  disabled: boolean;
  onClick: () => void;
}) {
  return (
    <button type="button" className={s.add} disabled={disabled} onClick={onClick}>
      <Icon name="plus" size={15} />
      {label}
    </button>
  );
}

function Remove({ label, onClick }: { label: string; onClick?: (() => void) | undefined }) {
  return (
    <button
      type="button"
      className={s.remove}
      aria-label={label}
      disabled={!onClick}
      onClick={onClick}
    >
      <Icon name="trash" />
    </button>
  );
}

/** A host and its port. Without onChange, it is the start URL's. */
function HostInputs({
  signIn = false,
  host,
  port,
  note,
  error,
  onChange,
  onRemove,
}: {
  signIn?: boolean;
  host: string;
  port: string;
  note: string;
  error: string | undefined;
  onChange?: (change: { host?: string; port?: string }) => void;
  onRemove?: () => void;
}) {
  const id = useId();
  const what = signIn ? "sign-in host" : "host";
  const input = {
    type: "text",
    autoComplete: "off",
    spellCheck: false,
    readOnly: !onChange,
    "aria-invalid": error ? true : undefined,
    "aria-describedby": error ? `${id}-error` : note ? `${id}-note` : undefined,
  } as const;
  return (
    <div className={s.row}>
      <div className={s.inputs}>
        <input
          {...input}
          aria-label={signIn ? "Sign-in host" : "Host"}
          placeholder={`Host, for example ${signIn ? "login" : "shop"}.example.com`}
          maxLength={255}
          className={cx(ui.input, s.input)}
          value={host}
          onChange={(e) => onChange?.({ host: e.target.value })}
        />
        <input
          {...input}
          aria-label="Port"
          placeholder="Port"
          inputMode="numeric"
          maxLength={5}
          className={cx(ui.input, s.input, s.port)}
          value={port}
          onChange={(e) => onChange?.({ port: e.target.value })}
        />
        <Remove label={`Remove ${what} ${host}`} onClick={onRemove} />
      </div>
      {error ? (
        <ErrorLine id={`${id}-error`}>{error}</ErrorLine>
      ) : (
        note && (
          <span id={`${id}-note`} className={s.note}>
            {note}
          </span>
        )
      )}
    </div>
  );
}

/** Allowed or excluded paths. */
function Paths({
  title,
  hint,
  what,
  empty,
  field,
  rows,
  errors,
  onAdd,
  onChange,
  onRemove,
}: {
  title: string;
  hint: string;
  what: string;
  empty?: string;
  field: PathField;
  rows: PathRow[];
  errors: Errors;
  onAdd: () => void;
  onChange: (id: number, path: string) => void;
  onRemove: (id: number) => void;
}) {
  const id = useId();
  return (
    <Section title={title} hint={hint}>
      {rows.length === 0 && empty && <span className={s.small}>{empty}</span>}
      {rows.map((r) => {
        const error = errors[`${field}:${r.id}`];
        return (
          <div key={r.id} className={s.row}>
            <div className={s.inputs}>
              <input
                type="text"
                aria-label={what.charAt(0).toUpperCase() + what.slice(1)}
                aria-invalid={error ? true : undefined}
                aria-describedby={error ? `${id}-${r.id}` : undefined}
                placeholder="/path"
                autoComplete="off"
                spellCheck={false}
                maxLength={1024}
                className={cx(ui.input, s.input)}
                value={r.path}
                onChange={(e) => onChange(r.id, e.target.value)}
              />
              <Remove label={`Remove ${what} ${r.path}`} onClick={() => onRemove(r.id)} />
            </div>
            <ErrorLine id={`${id}-${r.id}`}>{error}</ErrorLine>
          </div>
        );
      })}
      <ErrorLine>{errors[field]}</ErrorLine>
      <Add label={`Add ${what}`} disabled={rows.length >= MAX_PATHS} onClick={onAdd} />
    </Section>
  );
}

function RateField({
  value,
  error,
  onChange,
}: {
  value: string;
  error: string | undefined;
  onChange: (v: string) => void;
}) {
  const id = useId();
  return (
    <div className={ui.field}>
      <label htmlFor={id}>Requests per second at most</label>
      <span className={s.rateRow}>
        <input
          id={id}
          type="number"
          min={1}
          max={50}
          className={cx(ui.input, s.rate)}
          aria-invalid={error ? true : undefined}
          aria-describedby={`${id}-help`}
          value={value}
          onChange={(e) => onChange(e.target.value)}
        />
        <span id={`${id}-help`} className={s.note}>
          {error ? <ErrorLine>{error}</ErrorLine> : "1 to 50"}
        </span>
      </span>
    </div>
  );
}

import { useEffect, useRef, useState, type FormEvent } from "react";
import { Navigate, useLocation, useNavigate, useParams } from "react-router";

import { api } from "../api/client.ts";
import { Button, Chip, Notice, ui } from "../components/ui.tsx";
import { startLoginTest, useRefreshLoginTests } from "../features/logintests/api.ts";
import { fixOf, whyNotReady } from "../features/logintests/format.ts";
import { loginTestPage } from "../features/logintests/location.ts";
import { canManage, errorCode, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { Choice } from "../features/scans/BlackBoxForm.tsx";
import { listNames } from "../features/scans/format.ts";
import { useTarget } from "../features/targets/api.ts";
import { ErrorLine, Section } from "../features/targets/formParts.tsx";
import type { Target } from "../features/targets/format.ts";
import t from "../features/targets/targets.module.css";
import { getTestUser, useTestUser } from "../features/testusers/api.ts";
import type { Form } from "../features/testusers/fields.tsx";
import {
  askedAgain,
  certificateAskedAgain,
  credentialKey,
  credentialsToFix,
  draftOf,
  draftToFix,
  FIX_SECTIONS,
  isTyped,
  neededAgain,
  placeErrors,
  takesCode,
  toInput,
  tokenKey,
  typedSecrets,
  withoutSecrets,
  type Again,
  type Draft,
  type Errors,
} from "../features/testusers/form.ts";
import {
  METHODS,
  testUserErrorText,
  type FieldError,
  type Method,
  type TestUser,
} from "../features/testusers/format.ts";
import { MethodSection } from "../features/testusers/MethodSection.tsx";
import {
  ClientCertificate,
  OneTimeCode,
  SignedInCheck,
  Summary,
} from "../features/testusers/OptionSections.tsx";
import s from "../features/testusers/testusers.module.css";

const NOT_SAVED = "The test user was not saved. Check your connection and try again.";

/** New test user (design: TestUserForm). */
export function NewTestUserPage() {
  const { project, me } = useProjectContext();
  const { targetId = "" } = useParams();
  const target = useTarget(project.id, targetId);
  if (!canManage(project, me) || isArchived(project)) {
    return <Navigate to={`/projects/${project.name}/targets/${targetId}`} replace />;
  }
  if (target.isPending) return null;
  if (!target.data) return <NotThere what="target" failed={target.isError} />;
  return (
    <TestUserForm
      key={target.data.id}
      target={target.data}
      saved={null}
      onReload={() => undefined}
    />
  );
}

/** Edit test user (design: TestUserForm, Edit). */
export function EditTestUserPage() {
  const { targetId = "", testUserId = "" } = useParams();
  // Another one in the URL starts again: it is not a new version of this one.
  return <EditTestUser key={testUserId} targetId={targetId} testUserId={testUserId} />;
}

function EditTestUser({ targetId, testUserId }: { targetId: string; testUserId: string }) {
  const { project, me } = useProjectContext();
  const editable = canManage(project, me) && !isArchived(project);
  const target = useTarget(project.id, targetId);
  const query = useTestUser(project.id, targetId, testUserId, editable);
  // The version being edited. A change made by someone else meanwhile only
  // replaces it when the person asks for it.
  const [reloaded, setReloaded] = useState<TestUser | null>(null);
  const [first, setFirst] = useState<TestUser | null>(null);
  // Not what the cache had: it may be an older version.
  if (!first && query.data && !query.isFetching) setFirst(query.data);

  if (!editable) {
    return <Navigate to={`/projects/${project.name}/targets/${targetId}`} replace />;
  }
  const saved = reloaded ?? first;
  if ((!saved && query.isFetching) || target.isPending) return null;
  if (!target.data) return <NotThere what="target" failed={target.isError} />;
  if (!saved) return <NotThere what="test user" failed={query.isError} />;
  return (
    <TestUserForm
      key={`${saved.id}-${saved.version}`}
      target={target.data}
      saved={saved}
      onReload={setReloaded}
    />
  );
}

function NotThere({ what, failed }: { what: string; failed: boolean }) {
  return (
    <Notice tone="error" icon="alert">
      {failed
        ? `The ${what} could not be loaded. Reload the page to try again.`
        : `This ${what} does not exist.`}
    </Notice>
  );
}

/** The saved credential that an error is about. */
function keyOf(f: FieldError, d: Draft): string {
  const row = f.field === "token_values" && f.index !== undefined ? d.tokens[f.index] : undefined;
  return row ? tokenKey(row) : f.field;
}

function TestUserForm({
  target,
  saved,
  onReload,
}: {
  target: Target;
  saved: TestUser | null;
  onReload: (u: TestUser) => void;
}) {
  const { project } = useProjectContext();
  const navigate = useNavigate();
  const location = useLocation();
  const refresh = useRefreshLoginTests();
  // Opened from a login test that failed, to fix what it says.
  const fix = saved ? fixOf(location.state) : undefined;
  const back = `/projects/${project.name}/targets/${target.id}`;

  const [draft, setDraft] = useState(() => draftToFix(draftOf(saved, target), fix));
  const [errors, setErrors] = useState<Errors>({});
  const [failed, setFailed] = useState("");
  const [changed, setChanged] = useState(false);
  const [busy, setBusy] = useState(false);
  // Saved credentials that the person wants to replace, and those that the
  // API did not accept to keep.
  const [replacing, setReplacing] = useState(() => credentialsToFix(saved, fix));
  const [refused, setRefused] = useState<string[]>([]);
  const top = useRef<HTMLDivElement>(null);
  // Someone who left while it was being saved is not brought back.
  const shown = useRef(false);
  useEffect(() => {
    shown.current = true;
    return () => {
      shown.current = false;
    };
  }, []);

  useEffect(() => {
    if (fix) document.getElementById(FIX_SECTIONS[fix])?.scrollIntoView();
  }, [fix]);

  const again = saved && askedAgain(draft, target, saved);
  const certificateAgain = saved && certificateAskedAgain(draft, target, saved);
  const canKeep = (key: string) =>
    saved?.credentials_readable === true &&
    !refused.includes(key) &&
    !(key === "certificate" ? certificateAgain : again) &&
    saved.credentials.some((c) => credentialKey(c) === key);
  const form: Form = {
    draft,
    set: (change, ...corrected) => {
      setDraft((d) => ({ ...d, ...change }));
      setErrors((e) =>
        Object.fromEntries(Object.entries(e).filter(([k]) => !corrected.includes(k))),
      );
    },
    errors,
    target,
    saved,
    canKeep,
    kept: (key) =>
      canKeep(key) && !replacing.includes(key) && !isTyped(draft, key)
        ? saved?.credentials.find((c) => credentialKey(c) === key)
        : undefined,
    replace: (key) => setReplacing((all) => [...all, key]),
  };
  const wrong = Object.keys(errors).length;
  const notReady = whyNotReady(target);

  async function save(test: boolean) {
    setBusy(true);
    setErrors({});
    setFailed("");
    setChanged(false);
    const path = { projectId: project.id, targetId: target.id };
    const input = toInput(draft, target, saved);
    try {
      const { data, error } = saved
        ? await api.PUT("/api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}", {
            params: { path: { ...path, testUserId: saved.id } },
            body: { ...input, version: saved.version },
          })
        : await api.POST("/api/v1/projects/{projectId}/targets/{targetId}/test-users", {
            params: { path },
            body: input,
          });
      if (data) {
        const user = { targetId: target.id, testUserId: data.id };
        const problem = test ? await startLoginTest({ projectId: project.id, ...user }) : "";
        await refresh();
        if (!shown.current) return;
        if (test && !problem) await navigate(loginTestPage(project.name, user));
        else await navigate(back, { state: { loginTestError: problem } });
        return;
      }
      const code = errorCode(error);
      if (error && "fields" in error && error.fields?.length) {
        const fields = error.fields;
        setErrors(placeErrors(fields, draft));
        setRefused((all) => [
          ...all,
          ...fields.filter((f) => f.reason === "required_again").map((f) => keyOf(f, draft)),
        ]);
        top.current?.scrollIntoView();
      } else if (code === "name_taken") {
        setErrors({ name: `A test user named ${input.name} already exists on this target.` });
        top.current?.scrollIntoView();
      } else if (code === "test_user_changed") setChanged(true);
      else setFailed(testUserErrorText(error, NOT_SAVED));
    } catch {
      // What was typed does not stay on a page that may be left open. The
      // files do: their names are in sight, and they are on the computer.
      const typed = typedSecrets(draft);
      setDraft(withoutSecrets);
      setFailed(
        `${NOT_SAVED}${typed.length ? ` For safety, type ${listNames(typed)} again.` : ""}`,
      );
    } finally {
      setBusy(false);
    }
  }

  async function reload() {
    if (!saved) return;
    try {
      const now = await getTestUser(project.id, target.id, saved.id);
      if (now) onReload(now);
      else setFailed(testUserErrorText({ error: "not found" }, NOT_SAVED));
    } catch {
      setFailed("The test user could not be loaded. Try again.");
    }
  }

  return (
    <>
      <h2 className={t.pageTitle}>{saved ? `Edit test user · ${saved.name}` : "New test user"}</h2>
      <div className={s.columns} ref={top}>
        <form
          noValidate
          onSubmit={(e: FormEvent) => {
            e.preventDefault();
            void save(!notReady);
          }}
        >
          {/* What is being saved does not change meanwhile. */}
          <fieldset className={t.form} disabled={busy}>
            {wrong > 0 && (
              <Notice tone="error" icon="alert">
                Fix {wrong} {wrong === 1 ? "field" : "fields"} before saving.
              </Notice>
            )}
            {saved && !saved.credentials_readable && (
              <Notice tone="warning" icon="key">
                whisker’s encryption key has changed, so the saved credentials cannot be read. Type
                them again.
              </Notice>
            )}
            {saved?.credentials_readable && again && (
              <AgainNotice draft={draft} saved={saved} again={again} />
            )}
            <Section
              title="Name"
              hint="Shown in scans and findings, for example Admin or Customer."
            >
              <NameField
                value={draft.name}
                error={errors.name}
                onChange={(name) => form.set({ name }, "name")}
              />
              <Notice tone="warning" icon="user">
                Use an account made for testing, never a real person’s. Scans act as this account
                and can change its data.
              </Notice>
            </Section>
            <Section
              title="Sign-in method"
              hint="Pick how this account signs in. Not sure? Start with Login page and run the login test."
            >
              <div className={s.choices} role="radiogroup" aria-label="Sign-in method">
                {(Object.keys(METHODS) as Method[]).map((m) => (
                  <Choice
                    key={m}
                    name="method"
                    icon={METHODS[m].icon}
                    title={METHODS[m].title}
                    checked={draft.method === m}
                    onChoose={() => {
                      form.set({ method: m });
                      setErrors({});
                    }}
                    badge={
                      m === "login_page" && (
                        <span className={s.badge}>
                          <Chip tone="accent">Recommended</Chip>
                        </span>
                      )
                    }
                  >
                    {METHODS[m].text}
                  </Choice>
                ))}
              </div>
              <ErrorLine>{errors.method}</ErrorLine>
            </Section>
            <MethodSection form={form} projectId={project.id} />
            {takesCode(draft.method) && <OneTimeCode form={form} />}
            <ClientCertificate form={form} again={certificateAgain} />
            <SignedInCheck form={form} />
            {failed && (
              <Notice tone="error" icon="alert">
                {failed}
              </Notice>
            )}
            {changed && (
              <Notice tone="warning" icon="refresh">
                <strong>Someone else changed this test user, so it was not saved.</strong> What you
                wrote is still here.{" "}
                <button type="button" className={t.linkButton} onClick={() => void reload()}>
                  Discard it and load the current version
                </button>
              </Notice>
            )}
            {notReady && (
              <p id="save-and-test-not-ready" className={t.small}>
                {notReady}
              </p>
            )}
            <div className={t.buttons}>
              <Button
                type={notReady ? "button" : "submit"}
                disabled={busy || notReady !== ""}
                aria-describedby={notReady ? "save-and-test-not-ready" : undefined}
              >
                Save and test login
              </Button>
              <Button
                variant="secondary"
                type={notReady ? "submit" : "button"}
                disabled={busy}
                {...(notReady ? {} : { onClick: () => void save(false) })}
              >
                Save
              </Button>
              <Button variant="ghost" onClick={() => void navigate(back)}>
                Cancel
              </Button>
            </div>
          </fieldset>
        </form>
        <div className={t.preview}>
          <Summary form={form} />
          <Notice tone="info" icon="lock">
            Credentials are encrypted and can never be read again, even by you. In stored requests
            and responses they show as <span className={t.code}>[hidden]</span>.
          </Notice>
          <span className={t.note}>
            After saving, run the login test. Gray box scans need a passed test.
          </span>
        </div>
      </div>
    </>
  );
}

/** Why saved credentials have to be typed again (SEC-44). */
function AgainNotice({ draft, saved, again }: { draft: Draft; saved: TestUser; again: Again }) {
  const needed = neededAgain(draft, saved);
  if (needed.length === 0) return null;
  return (
    <Notice tone="warning" icon="refresh">
      {again.why} Type {listNames(needed)} again: whisker{" "}
      {again.address
        ? "never sends saved credentials to a new address."
        : "only uses saved credentials for the sign-in they were saved for."}
    </Notice>
  );
}

/** The section's title is its label. */
function NameField({
  value,
  error,
  onChange,
}: {
  value: string;
  error: string | undefined;
  onChange: (v: string) => void;
}) {
  return (
    <>
      <input
        type="text"
        className={ui.input}
        aria-label="Name"
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? "test-user-name-error" : undefined}
        placeholder="Name"
        maxLength={64}
        autoComplete="off"
        value={value}
        onChange={(e) => onChange(e.target.value)}
      />
      <ErrorLine id="test-user-name-error">{error}</ErrorLine>
    </>
  );
}

import { useState, type ReactNode } from "react";
import { Link, useNavigate } from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Button, Notice } from "../../components/ui.tsx";
import { useLoginTest } from "../logintests/api.ts";
import { explain, whyNotReady, type Fix } from "../logintests/format.ts";
import { LoginTestPanel } from "../logintests/LoginTestPanel.tsx";
import { useTestLogin } from "../logintests/useTestLogin.ts";
import { Select } from "../projects/parts.tsx";
import p from "../projects/projects.module.css";
import type { Target } from "../targets/format.ts";
import t from "../targets/targets.module.css";
import { InUse } from "../testusers/InUse.tsx";
import { LastTest } from "../testusers/LastTest.tsx";
import {
  certificateState,
  endsBefore,
  endText,
  METHODS,
  signsInWithoutBrowser,
  type TestUserSummary,
} from "../testusers/format.ts";
import { formatDuration } from "./format.ts";
import s from "./scans.module.css";

/**
 * The test user of a gray box scan, and why one cannot be used (F-008,
 * design: ScanNew04). In a white box scan it is optional (design: ScanNew05).
 */
export function SignInAs({
  projectId,
  projectName,
  target,
  users,
  user,
  optional,
  nobody,
  manager,
  timeLimit,
  onChoose,
}: {
  projectId: string;
  projectName: string;
  target: Target;
  users: TestUserSummary[];
  /** Undefined when there is none, or the chosen one was deleted. */
  user: TestUserSummary | undefined;
  /** A scan can go without one. */
  optional: boolean;
  /** This one does. */
  nobody: boolean;
  /** Managers can change the test user. */
  manager: boolean;
  /** When scans stop, in seconds. */
  timeLimit: number | undefined;
  onChoose: (id: string | null) => void;
}) {
  const navigate = useNavigate();
  const [opened, setOpened] = useState<string | null>(null);
  const login = useTestLogin(projectId, target.id, setOpened);
  const page = `/projects/${projectName}/targets/${target.id}`;
  const notReady = whyNotReady(target);
  const shown = users.find((u) => u.id === opened);
  const edit = (u: TestUserSummary, fix?: Fix) =>
    void navigate(`${page}/test-users/${u.id}/edit`, { state: fix && { fix } });

  return (
    <section className={s.section} aria-labelledby="test-user-title">
      <h2 id="test-user-title" className={s.sectionTitle}>
        Test user{optional && " · optional"}
      </h2>
      {users.length === 0 && !optional ? (
        <div className={p.empty}>
          <span className={p.emptyIcon}>
            <Icon name="users" size={20} />
          </span>
          <span className={p.emptyTitle}>No test users on this target</span>
          <span className={p.emptyText}>
            {manager ? (
              <>
                Add one in <Link to={page}>Targets › {target.name}</Link>.
              </>
            ) : (
              "A Manager of this project adds test users in Targets."
            )}
          </span>
        </div>
      ) : (
        <>
          <div className={s.signInAs}>
            <Select
              label="Sign in as"
              fieldClassName={s.targetField}
              value={user?.id ?? (nobody ? "" : "none")}
              onChange={(e) => onChoose(e.target.value || null)}
            >
              {optional && <option value="">Without signing in</option>}
              {!user && !nobody && (
                <option value="none" disabled>
                  Choose a test user
                </option>
              )}
              {users.map((u) => (
                <option key={u.id} value={u.id}>
                  {u.name} · {METHODS[u.method].title}
                </option>
              ))}
            </Select>
            {user && (
              <>
                <LastTest user={user} onOpen={() => setOpened(user.id)} />
                <Button
                  variant="secondary"
                  icon="play"
                  className={s.signInTest}
                  disabled={
                    login.starting ||
                    notReady !== "" ||
                    !user.credentials_readable ||
                    user.in_use_by !== undefined
                  }
                  onClick={() => void login.test(user)}
                >
                  Test login
                </Button>
              </>
            )}
          </div>
          {login.error && login.errorOf === user?.id && (
            <Notice tone="error" icon="alert">
              {login.error}
            </Notice>
          )}
          {!user && !nobody && (
            <Notice tone="warning" icon="alert">
              This test user no longer exists. Choose another one.
            </Notice>
          )}
          {user && (
            <UserNotice
              projectId={projectId}
              target={target}
              user={user}
              timeLimit={timeLimit}
              // Nobody can change it while a scan uses it.
              onFix={manager && !user.in_use_by ? (fix) => edit(user, fix) : null}
              manager={manager}
            />
          )}
          {user?.in_use_by && (
            <span className={t.note}>
              <InUse projectName={projectName} by={user.in_use_by} />. Its login can be tested when
              that scan ends.
            </span>
          )}
          {!optional && (
            <span className={t.note}>
              One test user per scan. To scan as both, launch two scans.
            </span>
          )}
          {optional && user && (
            <Notice tone="info" icon="info">
              ZAP does not attack the sign-in of this user. To test the login itself, launch a scan
              without signing in.
            </Notice>
          )}
          {nobody && (
            <span className={t.note}>
              ZAP tests the target without signing in.{" "}
              {users.length > 0
                ? "Choose a test user to also test what it can reach."
                : "This target has no test users."}
            </span>
          )}
        </>
      )}
      {shown && (
        <LoginTestPanel
          key={shown.id}
          projectId={projectId}
          target={target}
          user={shown}
          editable={manager}
          testable
          notReady={notReady}
          onFix={(fix) => edit(shown, fix)}
          onClose={() => setOpened(null)}
        />
      )}
    </section>
  );
}

/** Whether a scan can sign in with it, as the API decides. */
export function canSignIn(u: TestUserSummary): boolean {
  return (
    u.credentials_readable &&
    u.last_login_test?.status === "passed" &&
    !(u.certificate_expires_at && certificateState(u.certificate_expires_at).kind === "expired")
  );
}

/** Why it cannot be used, or may stop working during the scan. */
function UserNotice({
  projectId,
  target,
  user,
  timeLimit,
  manager,
  onFix,
}: {
  projectId: string;
  target: Target;
  user: TestUserSummary;
  timeLimit: number | undefined;
  manager: boolean;
  /** Null for who cannot change it, or not now. */
  onFix: ((fix?: Fix) => void) | null;
}) {
  const who = manager ? "When the scan ends, you" : "A Manager of this project";
  const link = (text: string, fix?: Fix) =>
    onFix && (
      <button
        type="button"
        className={`${t.linkButton} ${s.inlineLink}`}
        onClick={() => onFix(fix)}
      >
        {text}
      </button>
    );
  if (!user.credentials_readable)
    return (
      <Notice tone="error" icon="key">
        <strong>The credentials of {user.name} cannot be read.</strong> The key of whisker changed
        since they were typed.{" "}
        {link("Type them again", "credentials") ?? `${who} must type them again`}.
      </Notice>
    );
  const certificate = user.certificate_expires_at;
  if (certificate && certificateState(certificate).kind === "expired")
    return (
      <Notice tone="error" icon="alert">
        <strong>The client certificate of {user.name} has expired.</strong>{" "}
        {link("Replace the certificate", "certificate") ?? `${who} must replace it`}.
      </Notice>
    );
  switch (user.last_login_test?.status) {
    case undefined:
      return (
        <Notice tone="warning" icon="alert">
          <strong>Not tested since the last change.</strong> Run the login test; scans that sign in
          need a passed test.
        </Notice>
      );
    case "queued":
    case "running":
      return (
        <Notice tone="info" icon="clock">
          The login test has not ended yet. The scan can launch once it passes.
        </Notice>
      );
    case "not_confirmed":
      return (
        <Notice tone="warning" icon="alert">
          <strong>Not confirmed.</strong> Nothing tells whether the account is signed in.{" "}
          {link("Set how to know it is signed in", "check") ??
            `${who} must set how to know it is signed in`}
          .
        </Notice>
      );
    case "failed":
      return (
        <FailedNotice
          projectId={projectId}
          target={target}
          user={user}
          edit={link("Edit test user")}
          who={who}
        />
      );
    case "passed":
      break;
  }
  const limit = timeLimit ?? 0;
  const [ends, what, again] = endsBefore(user.token_expires_at, limit)
    ? [user.token_expires_at, "token", link("Paste a new token", "credentials")]
    : endsBefore(certificate, limit)
      ? [certificate, "client certificate", link("Replace the certificate", "certificate")]
      : [];
  const browser = signsInWithoutBrowser(user.method) && (
    <Notice tone="info" icon="info">
      <strong>The scan may miss the pages behind the login.</strong> {METHODS[user.method].title}{" "}
      signs in without a browser, and many single-page apps keep the session there. If this is one,{" "}
      {link("change the method to Login page") ??
        `${who.replace(/^[AW]/, (c) => c.toLowerCase())} can change the method to Login page`}
      .
    </Notice>
  );
  if (!ends) return browser;
  const hours = formatDuration(new Date(0).toISOString(), new Date(limit * 1000).toISOString());
  return (
    <>
      <Notice tone="warning" icon="clock">
        <strong>
          The {what} {endText(ends)}.
        </strong>{" "}
        {what === "token"
          ? `Scans stop after ${hours}, and whisker cannot renew a pasted token.`
          : `Scans stop after ${hours}.`}{" "}
        The scan may lose the session. {again}
      </Notice>
      {browser}
    </>
  );
}

function FailedNotice({
  projectId,
  target,
  user,
  edit,
  who,
}: {
  projectId: string;
  target: Target;
  user: TestUserSummary;
  /** Null for who cannot edit it. */
  edit: ReactNode;
  who: string;
}) {
  const { data: test } = useLoginTest({ projectId, targetId: target.id, testUserId: user.id });
  const why = test?.status === "failed" ? explain(test, user.method) : null;
  const title = why?.title.replace(/^[A-Z]/, (c) => c.toLowerCase());
  let todo: ReactNode = why?.todo;
  // Only some failures are solved in the settings of the test user.
  if (!why || why.fix)
    todo = edit ? <>{edit}, then test again.</> : `${who} must fix the test user.`;
  return (
    <Notice tone="error" icon="alert">
      <strong>Last login test failed{title ? ":" : "."}</strong> {title && `${title}.`} {todo}
    </Notice>
  );
}

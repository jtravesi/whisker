import { useState } from "react";
import { useLocation, useNavigate, useSearchParams } from "react-router";

import { api } from "../../api/client.ts";
import { Dialog } from "../../components/Dialog.tsx";
import { Icon } from "../../components/icons.tsx";
import { Button, Chip, cx } from "../../components/ui.tsx";
import { whyNotReady, type Fix } from "../logintests/format.ts";
import { LoginTestPanel } from "../logintests/LoginTestPanel.tsx";
import { useTestLogin } from "../logintests/useTestLogin.ts";
import p from "../projects/projects.module.css";
import { Buttons, ErrorNotice } from "../targets/TargetDialogs.tsx";
import type { Target } from "../targets/format.ts";
import t from "../targets/targets.module.css";
import a from "../users/admin.module.css";
import { useRefreshTestUsers, useTestUsers } from "./api.ts";
import { MAX_TEST_USERS, METHODS, testUserErrorText, type TestUserSummary } from "./format.ts";
import { InUse } from "./InUse.tsx";
import { LastTest } from "./LastTest.tsx";
import { LOGIN_TEST_PARAM, loginTestError } from "../logintests/location.ts";
import s from "./testusers.module.css";

/** The test users of a target, on its page (design: TargetUsers). */
export function TestUsersPanel({
  projectId,
  projectName,
  target,
  manager,
  analyst,
  editable,
  testable,
}: {
  projectId: string;
  projectName: string;
  target: Target;
  manager: boolean;
  /** An Analyst, or a Manager: they can see login tests. */
  analyst: boolean;
  /** A Manager, in a project that is not archived. */
  editable: boolean;
  /** An Analyst or a Manager, in a project that is not archived. */
  testable: boolean;
}) {
  const users = useTestUsers(projectId, target.id);
  const navigate = useNavigate();
  const location = useLocation();
  // The login test that is open is in the URL, to be able to send it.
  const [params, setParams] = useSearchParams();
  const [deleting, setDeleting] = useState<TestUserSummary | null>(null);
  const list = users.data;
  const opened = analyst && list?.find((u) => u.id === params.get(LOGIN_TEST_PARAM));
  const notReady = whyNotReady(target);
  const base = `/projects/${projectName}/targets/${target.id}/test-users`;
  const full = (list?.length ?? 0) >= MAX_TEST_USERS;
  const open = (id: string | null) =>
    setParams(
      (now) => {
        const next = new URLSearchParams(now);
        if (id) next.set(LOGIN_TEST_PARAM, id);
        else next.delete(LOGIN_TEST_PARAM);
        return next;
      },
      { replace: true, state: null },
    );
  // The error of the state: saved to be tested, and the test did not start.
  const login = useTestLogin(projectId, target.id, open, loginTestError(location.state));
  const fix = (u: TestUserSummary, what: Fix) =>
    void navigate(`${base}/${u.id}/edit`, { state: { fix: what } });
  const add = (
    <Button
      variant={list?.length ? "secondary" : "primary"}
      icon="plus"
      compact={Boolean(list?.length)}
      disabled={full}
      aria-describedby={full ? "test-users-full" : undefined}
      onClick={() => void navigate(`${base}/new`)}
    >
      Add test user
    </Button>
  );
  return (
    <section className={t.card} aria-labelledby="test-users-title">
      <div className={t.cardHead}>
        <h2 id="test-users-title" className={t.cardTitle}>
          Test users{list && ` · ${list.length} of ${MAX_TEST_USERS}`}
        </h2>
        {editable && list && list.length > 0 && (
          <div className={s.add}>
            {add}
            {full && (
              <span id="test-users-full" className={t.note}>
                Two test users at most. Delete one to add another.
              </span>
            )}
          </div>
        )}
      </div>
      <ErrorNotice>{login.error}</ErrorNotice>
      {users.isPending && (
        <div className={t.skeleton} aria-label="Loading test users" role="status">
          <div />
          <div />
        </div>
      )}
      {users.isError && !list && (
        <p className={t.small}>
          Test users could not be loaded.{" "}
          <button type="button" className={t.linkButton} onClick={() => void users.refetch()}>
            Try again
          </button>
        </p>
      )}
      {list?.length === 0 && (
        <div className={p.empty}>
          <span className={p.emptyIcon}>
            <Icon name="users" size={20} />
          </span>
          <span className={p.emptyTitle}>No test users yet</span>
          {editable && (
            <>
              <span className={p.emptyText}>
                Add an account that gray box scans sign in with. Up to two per target, for example
                Admin and Customer.
              </span>
              {add}
            </>
          )}
          {!manager && <span className={p.emptyText}>A Manager of this project adds them.</span>}
        </div>
      )}
      {list && list.length > 0 && (
        <>
          {!manager && (
            <p className={t.small}>
              {testable
                ? "You can run the login test. Managers of the project change the settings."
                : "You can see test users and their last login test."}
            </p>
          )}
          {testable && notReady && (
            <p id="test-login-not-ready" className={t.small}>
              {notReady}
            </p>
          )}
          {list.map(
            (u) =>
              u.in_use_by && (
                <p key={u.id} id={`in-use-${u.id}`} className={t.small}>
                  <strong>{u.name}:</strong> <InUse projectName={projectName} by={u.in_use_by} />.{" "}
                  {editable
                    ? "Test login, Edit and Delete return when it ends."
                    : testable && "Test login returns when it ends."}
                </p>
              ),
          )}
          <div className={a.tableWrap}>
            <table className={a.table}>
              <thead>
                <tr>
                  <th scope="col">Name</th>
                  <th scope="col">Sign-in method</th>
                  <th scope="col">Last login test</th>
                  <th scope="col" className={t.right}>
                    Actions
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.map((u) => (
                  <tr key={u.id}>
                    <td>
                      <span className={s.name}>{u.name}</span>
                      {!u.credentials_readable && (
                        <span className={s.unreadable}>
                          <Chip tone="warning" icon="key">
                            Credentials cannot be read
                          </Chip>
                        </span>
                      )}
                      {u.in_use_by && (
                        <span className={s.unreadable}>
                          <Chip tone="accent" icon="lock">
                            In use · scan #{u.in_use_by.number}
                          </Chip>
                        </span>
                      )}
                    </td>
                    <td>{METHODS[u.method].title}</td>
                    <td>
                      <LastTest user={u} {...(analyst && { onOpen: () => open(u.id) })} />
                    </td>
                    <td className={cx(t.right, !testable && t.never)}>
                      {testable ? (
                        <div className={t.actions}>
                          <Button
                            variant="secondary"
                            icon="play"
                            className={t.smallButton}
                            aria-label={`Test login as ${u.name}`}
                            aria-describedby={
                              u.in_use_by
                                ? `in-use-${u.id}`
                                : notReady
                                  ? "test-login-not-ready"
                                  : undefined
                            }
                            disabled={
                              login.starting ||
                              notReady !== "" ||
                              !u.credentials_readable ||
                              u.in_use_by !== undefined
                            }
                            onClick={() => void login.test(u)}
                          >
                            Test login
                          </Button>
                          {editable && (
                            <>
                              <Button
                                variant="secondary"
                                icon="edit"
                                className={t.smallButton}
                                aria-label={`Edit ${u.name}`}
                                aria-describedby={u.in_use_by && `in-use-${u.id}`}
                                disabled={u.in_use_by !== undefined}
                                onClick={() => void navigate(`${base}/${u.id}/edit`)}
                              >
                                Edit
                              </Button>
                              <button
                                type="button"
                                className={cx(t.remove, s.delete)}
                                aria-label={`Delete ${u.name}`}
                                aria-describedby={u.in_use_by && `in-use-${u.id}`}
                                disabled={u.in_use_by !== undefined}
                                onClick={() => setDeleting(u)}
                              >
                                <Icon name="trash" />
                              </button>
                            </>
                          )}
                        </div>
                      ) : (
                        "—"
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
      {opened && (
        <LoginTestPanel
          key={opened.id}
          projectId={projectId}
          target={target}
          user={opened}
          editable={editable}
          testable={testable}
          notReady={notReady}
          onFix={(what) => fix(opened, what)}
          onClose={() => open(null)}
        />
      )}
      {deleting && (
        <DeleteTestUserDialog
          projectId={projectId}
          targetId={target.id}
          user={deleting}
          onClose={() => setDeleting(null)}
        />
      )}
    </section>
  );
}

const NOT_DELETED = "The test user was not deleted. Check your connection and try again.";

function DeleteTestUserDialog({
  projectId,
  targetId,
  user,
  onClose,
}: {
  projectId: string;
  targetId: string;
  user: TestUserSummary;
  onClose: () => void;
}) {
  const refresh = useRefreshTestUsers();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function remove() {
    setBusy(true);
    setError("");
    try {
      const { error: err, response } = await api.DELETE(
        "/api/v1/projects/{projectId}/targets/{targetId}/test-users/{testUserId}",
        { params: { path: { projectId, targetId, testUserId: user.id } } },
      );
      if (response.ok) onClose();
      else setError(testUserErrorText(err, NOT_DELETED));
      await refresh();
    } catch {
      setError(NOT_DELETED);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog open title={`Delete test user ${user.name}?`} width={520} busy={busy} onClose={onClose}>
      <ErrorNotice>{error}</ErrorNotice>
      <p className={p.dialogText}>
        Its credentials, one-time code seed and certificate are deleted for good.
      </p>
      <p className={p.dialogText}>
        Its scans and findings are kept and still say they were found as {user.name}.
      </p>
      <Buttons
        confirm="Delete test user"
        icon="trash"
        danger
        disabled={busy}
        busy={busy}
        onClose={onClose}
        onConfirm={() => void remove()}
      />
    </Dialog>
  );
}

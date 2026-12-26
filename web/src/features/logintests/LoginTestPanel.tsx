import { useEffect, useRef, useState, type ReactNode } from "react";

import { Icon } from "../../components/icons.tsx";
import { SidePanel } from "../../components/SidePanel.tsx";
import { Button, Chip, cx, Notice, SrOnly } from "../../components/ui.tsx";
import { useNow } from "../../components/useNow.ts";
import { useMembers } from "../projects/api.ts";
import { memberName } from "../projects/format.ts";
import { formatDateTime, hhmm } from "../scans/format.ts";
import { Spinner } from "../scans/parts.tsx";
import scans from "../scans/scans.module.css";
import type { Target } from "../targets/format.ts";
import { Fact } from "../targets/parts.tsx";
import { useAddSignInHost } from "../targets/signInHost.ts";
import t from "../targets/targets.module.css";
import { METHODS, type TestUserSummary } from "../testusers/format.ts";
import admin from "../users/admin.module.css";
import {
  cancelLoginTest,
  pictureUrl,
  startLoginTest,
  useLoginTest,
  useRefreshLoginTests,
  type TestUserPath,
} from "./api.ts";
import {
  beforeText,
  clockText,
  explain,
  isActive,
  pathOf,
  secondsText,
  STATE_LABELS,
  STEP_LABELS,
  tookText,
  type Explanation,
  type Fix,
  type LoginTest,
  type LoginTestStatus,
  type Proof,
  type Step,
} from "./format.ts";
import s from "./logintests.module.css";

/** The result of a login test (designs: LoginTest, TargetUsers). */
export function LoginTestChip({ status }: { status: LoginTestStatus | undefined }) {
  switch (status) {
    case undefined:
      return <Chip tone="neutral">Not tested</Chip>;
    case "queued":
      return (
        <Chip tone="neutral" icon="clock">
          Waiting to test
        </Chip>
      );
    case "running":
      return (
        <span className={scans.chipSpin}>
          <Chip tone="accent" icon="running">
            Testing…
          </Chip>
        </span>
      );
    case "passed":
      return (
        <Chip tone="success" icon="check">
          Login test passed
        </Chip>
      );
    case "not_confirmed":
      return (
        <Chip tone="warning" icon="alert">
          Not confirmed
        </Chip>
      );
    case "failed":
      return (
        <Chip tone="danger" icon="cross">
          Login test failed
        </Chip>
      );
  }
}

/** The last login test of a test user, as it runs and once it ends (design: LoginTest). */
export function LoginTestPanel({
  projectId,
  target,
  user,
  editable,
  testable,
  notReady: targetNotReady,
  onFix,
  onClose,
}: {
  projectId: string;
  target: Target;
  user: TestUserSummary;
  /** A Manager, in a project that is not archived. */
  editable: boolean;
  /** The same, or an Analyst. */
  testable: boolean;
  /** Why no test can start now. */
  notReady: string;
  /** Opens the form of the test user where the problem is. */
  onFix: (fix: Fix) => void;
  onClose: () => void;
}) {
  const path = { projectId, targetId: target.id, testUserId: user.id };
  const notReady = user.in_use_by
    ? "A scan is using this test user. It can be tested and edited when the scan ends."
    : targetNotReady;
  const query = useLoginTest(path);
  const refresh = useRefreshLoginTests();
  const host = useAddSignInHost(projectId, target);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const test = query.data;
  const active = test && isActive(test.status);
  const why = test && !active && test.status !== "passed" ? explain(test, user.method) : null;

  // Someone who closed it meanwhile may have opened another one, or left.
  const shown = useRef(false);
  useEffect(() => {
    shown.current = true;
    return () => {
      shown.current = false;
    };
  }, []);

  async function start() {
    setBusy(true);
    setError("");
    const failed = await startLoginTest(path);
    await refresh();
    setBusy(false);
    setError(failed);
  }
  async function cancel() {
    setBusy(true);
    setError("");
    const { gone, error: failed } = await cancelLoginTest(path);
    await refresh();
    setBusy(false);
    setError(failed);
    if (gone && shown.current) onClose();
  }
  const again = testable && (
    <Button
      variant="secondary"
      icon="refresh"
      disabled={busy || host.busy || notReady !== "" || !user.credentials_readable}
      aria-describedby={notReady ? "login-test-not-ready" : undefined}
      onClick={() => void start()}
    >
      {test ? "Test again" : "Test login"}
    </Button>
  );
  const { fix, addHost } = why ?? {};
  let footer: ReactNode = null;
  if (active)
    footer = testable && (
      <Button variant="secondary" disabled={busy} onClick={() => void cancel()}>
        Cancel test
      </Button>
    );
  else if (test !== undefined)
    footer = (
      <>
        {again}
        {test?.status === "passed" && <Button onClick={onClose}>Close</Button>}
        {editable && fix && (
          <Button disabled={user.in_use_by !== undefined} onClick={() => onFix(fix.to)}>
            {fix.label}
          </Button>
        )}
        {editable && addHost && (
          <Button
            icon="key"
            disabled={busy || host.busy}
            // The test is deleted with it: it was about other hosts.
            onClick={() =>
              void host.add(addHost).then(async (added) => {
                await refresh();
                if (added && shown.current) onClose();
              })
            }
          >
            Add as sign-in host
          </Button>
        )}
      </>
    );

  return (
    <SidePanel
      title={`Login test · ${user.name}`}
      subtitle={`${target.name} · ${METHODS[user.method].title}`}
      footer={footer}
      onClose={onClose}
    >
      {(error || host.error) && (
        <Notice tone="error" icon="alert">
          {error || host.error}
        </Notice>
      )}
      {query.isPending && (
        <div className={t.skeleton} aria-label="Loading the login test" role="status">
          <div />
          <div />
        </div>
      )}
      {query.isError && !test && (
        <p className={s.text}>
          The login test could not be loaded.{" "}
          <button type="button" className={t.linkButton} onClick={() => void query.refetch()}>
            Try again
          </button>
        </p>
      )}
      {test === null && (
        <>
          <div>
            <LoginTestChip status={undefined} />
          </div>
          <p className={s.text}>
            There is no login test of this test user. The last one was cancelled, or the test user
            or the target changed after it.
          </p>
        </>
      )}
      {test && (
        <>
          <Head test={test} />
          {test.status === "queued" && <Waiting test={test} />}
          {test.status === "running" && (
            <div role="progressbar" aria-label="Running" className={scans.indeterminate}>
              <span />
            </div>
          )}
          {test.status === "passed" && <Passed test={test} />}
          {why && (
            <Problem
              test={test}
              why={why}
              // The button of a Manager says the rest.
              manager={
                !editable && why.managers ? <Managers projectId={projectId} test={test} /> : null
              }
            />
          )}
          <Steps steps={test.steps} />
          {test.has_picture && <Picture path={path} test={test} />}
        </>
      )}
      {testable && !active && notReady && (
        <p id="login-test-not-ready" className={t.small}>
          {notReady}
        </p>
      )}
    </SidePanel>
  );
}

function Head({ test }: { test: LoginTest }) {
  const { started_at: started, finished_at: finished } = test;
  return (
    <div className={s.line}>
      <LoginTestChip status={test.status} />
      {test.status === "running" && started && (
        <Elapsed key={test.id} from={started} limit={test.time_limit_seconds} />
      )}
      {finished && test.status !== "passed" && (
        <span className={s.dim}>
          {formatDateTime(finished)}
          {started && test.status === "failed" && ` · took ${tookText(started, finished)}`}
        </span>
      )}
    </div>
  );
}

/** The time since it started. No percentage: nobody knows how long a login takes. */
function Elapsed({ from, limit }: { from: string; limit: number }) {
  const now = useNow();
  // The clock of this computer may not be that of whisker.
  const seconds = Math.min((now - Date.parse(from)) / 1000, limit);
  return (
    <span className={s.dim}>
      {clockText(seconds)} · stops at {clockText(limit)}
    </span>
  );
}

function Waiting({ test }: { test: LoginTest }) {
  const ahead = test.ahead ?? 0;
  const minutes = Math.round(test.time_limit_seconds / 60);
  return (
    <div className={s.group}>
      <p className={s.text}>
        {ahead > 0
          ? "Another login test is running. This one starts when it ends."
          : "This test is about to start."}
      </p>
      <span className={s.dim}>
        {ahead > 0 && `${ahead} ahead · `}tests take up to {minutes} minutes
      </span>
    </div>
  );
}

function Passed({ test }: { test: LoginTest }) {
  const { started_at: started, finished_at: finished, needed_requests: needed } = test;
  return (
    <>
      <Notice tone="success" icon="check">
        <span className={s.anywhere}>
          <strong>Signed in.</strong> {test.proof && <ProofText proof={test.proof} />}
        </span>
      </Notice>
      <div className={s.facts}>
        <Fact label="Tested by">{test.started_by}</Fact>
        {finished && <Fact label="When">{formatDateTime(finished)}</Fact>}
        {started && finished && <Fact label="Took">{tookText(started, finished)}</Fact>}
      </div>
      {needed.length > 0 && (
        <div className={s.group}>
          <span className={s.label}>Requests that signing in needed · {needed.length}</span>
          <div className={admin.tableWrap}>
            <table className={cx(admin.table, s.table)}>
              <thead>
                <tr>
                  <th scope="col">Method</th>
                  <th scope="col">URL</th>
                </tr>
              </thead>
              <tbody>
                {needed.map((r) => (
                  <tr key={`${r.method} ${r.url}`}>
                    <td className={t.code}>{r.method}</td>
                    <td>
                      <span className={s.url} title={r.url}>
                        <bdi>{r.url}</bdi>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {test.session_ends_at && (
        <span className={s.dim}>The session ends: {formatDateTime(test.session_ends_at)}.</span>
      )}
    </>
  );
}

const Mono = ({ children }: { children: string }) => <span className={t.code}>{children}</span>;

/** The page that proves the session, with and without it. */
function ProofText({ proof }: { proof: Proof }) {
  const cookies = proof.cookies;
  return (
    <>
      After signing in, <Mono>{pathOf(proof.url)}</Mono>{" "}
      {proof.shows
        ? `shows “${proof.shows}”`
        : proof.lacks
          ? `does not show “${proof.lacks}” any more`
          : `answers ${proof.with.status}`}
      {cookies.length > 0 && (
        <>
          {" "}
          and there {cookies.length === 1 ? "is a new cookie, " : "are new cookies: "}
          <Mono>{cookies.join(", ")}</Mono>
        </>
      )}
      . {beforeText(proof)}
      {proof.headers.length > 0 && (
        <>
          {" "}
          The session goes in <Mono>{proof.headers.join(", ")}</Mono>.
        </>
      )}
    </>
  );
}

function Problem({
  test,
  why,
  manager,
}: {
  test: LoginTest;
  why: Explanation;
  manager: ReactNode;
}) {
  if (test.status === "not_confirmed")
    return (
      <>
        <Notice tone="warning" icon="alert">
          <strong>{why.title}</strong> {why.text}
        </Notice>
        {manager ?? <p className={s.text}>{why.todo}</p>}
      </>
    );
  const at = test.steps.find((x) => x.state === "failed");
  return (
    <>
      <Notice tone="error" icon="alert">
        <span className={s.anywhere}>
          <strong>{why.title}</strong>
          {at && ` at step “${STEP_LABELS[at.step]}”`}. {why.text}
        </span>
      </Notice>
      <div className={s.group}>
        <span className={s.label}>What to do</span>
        <p className={s.text}>{why.todo}</p>
        {manager}
      </div>
    </>
  );
}

/** For Analysts: who can fix it. */
function Managers({ projectId, test }: { projectId: string; test: LoginTest }) {
  const members = useMembers(projectId);
  const one = members.data?.find((m) => m.role === "manager" && m.status === "active");
  const name = one ? `, such as ${memberName(one.user)},` : "";
  return (
    <p className={s.text}>
      {test.status === "not_confirmed"
        ? `A Manager of this project${name} can set how to know it is signed in.`
        : `Only Managers of this project${name} can change the sign-in settings. Send them this result.`}
    </p>
  );
}

const STEP_STYLES: Record<Step["state"], string | undefined> = {
  pending: s.pending,
  running: s.running,
  done: s.done,
  skipped: s.done,
  not_confirmed: s.unsure,
  failed: s.failed,
};

function Mark({ state }: { state: Step["state"] }) {
  switch (state) {
    case "pending":
      return <span className={s.circle} />;
    case "running":
      return <Spinner />;
    case "failed":
      return <Icon name="cross" size={16} />;
    case "not_confirmed":
      return <Icon name="alert" size={16} />;
    default:
      return <Icon name="check" size={16} />;
  }
}

function Steps({ steps }: { steps: Step[] }) {
  return (
    <ol className={s.steps}>
      {steps.map((x) => (
        <li key={x.step} className={cx(s.step, STEP_STYLES[x.state])}>
          <span className={s.mark}>
            <Mark state={x.state} />
          </span>
          <span className={s.stepText}>
            {STEP_LABELS[x.step]}
            {x.state === "skipped" && " · not needed"}
            <SrOnly> · {STATE_LABELS[x.state]}</SrOnly>
          </span>
          {x.state !== "pending" && x.state !== "running" && (
            <span className={s.dim}>{x.milliseconds ? secondsText(x.milliseconds) : "—"}</span>
          )}
        </li>
      ))}
    </ol>
  );
}

/** The last page. It is a picture of the target: whisker made it again as a PNG. */
function Picture({ path, test }: { path: TestUserPath; test: LoginTest }) {
  const src = pictureUrl(path, test.id);
  const at = test.finished_at && new Date(test.finished_at);
  return (
    <figure className={s.picture}>
      <div className={s.frame}>
        {test.url && <span className={s.address}>{test.url}</span>}
        <img src={src} alt="The last page of the login test" />
      </div>
      <figcaption>
        Last page{test.status === "failed" && ", at the failed step"}
        {at && ` · ${hhmm(at)}:${String(at.getSeconds()).padStart(2, "0")}`} ·{" "}
        <a href={src} target="_blank" rel="noreferrer">
          Open full size
        </a>
      </figcaption>
    </figure>
  );
}

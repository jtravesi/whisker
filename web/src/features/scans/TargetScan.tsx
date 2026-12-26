import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { Button, Chip, cx, Notice } from "../../components/ui.tsx";
import { useNow } from "../../components/useNow.ts";
import { formatDate } from "../projects/format.ts";
import { Select } from "../projects/parts.tsx";
import { useTarget } from "../targets/api.ts";
import { sameTarget } from "../targets/format.ts";
import { ScopeView } from "../targets/parts.tsx";
import type { Method } from "../testusers/format.ts";
import a from "../users/admin.module.css";
import { BLOCKED_PAGE, useBlockedRequests } from "./api.ts";
import {
  blockedReasonText,
  formatCount,
  formatDateTime,
  isActive,
  JOB_FAILURES,
  listNames,
  PHASE_LABELS,
  phasesOf,
  phaseText,
  TOOLS,
  zapKind,
  type BlockedReason,
  type Scan,
  type ScanIntensity,
  type ScanJob,
  type ScanTool,
} from "./format.ts";
import { JobFrame, Spinner } from "./parts.tsx";
import s from "./scans.module.css";
import { sessionText, signInFailure } from "./session.ts";

// The parts of a black box scan's page (F-007, design: ScanDetail03). The
// URLs come from the scanned application: plain text, never links (SEC-16).

type Target = NonNullable<Scan["target"]>;

function Figure({ n, label }: { n: number; label: string }) {
  return (
    <div className={s.figure}>
      <span className={s.figureCount}>{formatCount(n)}</span>
      <span className={s.figureLabel}>{label}</span>
    </div>
  );
}

/** How the session of a gray box scan goes (design: ScanDetail04). */
function SessionBox({ job, method }: { job: ScanJob; method: Method }) {
  const now = useNow();
  const text =
    job.session && job.fail_reason !== "sign_in_failed"
      ? sessionText(job.session, method, job.status === "running", now)
      : null;
  if (!text) return null;
  return (
    <div className={s.session}>
      <span className={s.sessionState} aria-live="polite">
        Session{" "}
        <Chip tone={text.tone} icon={text.icon}>
          {text.state}
        </Chip>
      </span>
      {text.line && <span className={s.sessionLine}>{text.line}</span>}
    </div>
  );
}

/**
 * What ZAP has done so far, or did (designs: ScanDetail03, ZAP card, and
 * ScanDetail04).
 */
export function ZapCard({
  job,
  waitsFor = [],
  intensity,
  user,
  loginTest,
}: {
  job: ScanJob;
  /** The tools of the code that it still waits for, in a white box scan. */
  waitsFor?: ScanTool[];
  intensity: ScanIntensity;
  /** Who it signs in as. */
  user?: Scan["test_user"];
  /** Where to test the login of that user, for who can. */
  loginTest?: string | null;
}) {
  const navigate = useNavigate();
  const phases = phasesOf(intensity, user !== undefined);
  const at = job.phase ? phases.indexOf(job.phase) : -1;
  const problem = user && job.sign_in_problem && signInFailure(job.sign_in_problem, user);
  const failure = job.status === "failed" && job.fail_reason ? JOB_FAILURES[job.fail_reason] : null;
  const notSignedIn = job.fail_reason === "sign_in_failed";
  const progress = job.phase !== undefined || (job.requests?.sent ?? 0) > 0;
  return (
    <JobFrame job={job} kind={zapKind(intensity, user !== undefined)}>
      {job.status === "queued" && (
        <span className={s.jobNote}>
          {waitsFor.includes("opengrep")
            ? "Starts when Opengrep finishes, to receive the routes of the code."
            : waitsFor.length > 0
              ? `Starts when ${listNames(waitsFor.map((t) => TOOLS[t].label))} finishes.`
              : "Waiting for a free worker. Scans of the same target take turns."}
        </span>
      )}
      {job.status === "failed" && (
        <div className={s.failure}>
          <span className={s.failureLabel}>{problem?.label ?? failure?.label ?? "Failed"}</span>
          <span className={cx(s.jobNote, s.anywhere)}>
            {problem?.text ??
              (job.fail_reason === "timeout"
                ? `Stopped at the time limit${phaseText(job.phase)}.`
                : failure?.hint)}
            {!problem && !job.partial && " No findings."}
          </span>
          {notSignedIn && loginTest && (
            <div className={s.row}>
              <Button
                variant="secondary"
                icon="play"
                className={s.smallButton}
                onClick={() => void navigate(loginTest)}
              >
                Run the login test
              </Button>
            </div>
          )}
        </div>
      )}
      {job.status === "cancelled" && (
        <span className={s.jobNote}>Stopped before it finished. No findings from this tool.</span>
      )}
      {user && <SessionBox job={job} method={user.method} />}
      {progress && (
        <div className={s.jobRunning}>
          {!notSignedIn && (
            <div className={s.figures}>
              <Figure n={job.urls ?? 0} label="URLs found" />
              <Figure n={job.requests?.sent ?? 0} label="Requests sent" />
              <Figure n={job.requests?.blocked ?? 0} label="Requests blocked" />
            </div>
          )}
          <div className={s.phases}>
            {phases.map((phase, i) =>
              job.status === "done" || i < at ? (
                <span key={phase} className={s.phaseDone}>
                  ✓ {PHASE_LABELS[phase]}
                </span>
              ) : user && job.status === "failed" && i === at ? (
                <span key={phase} className={s.phaseFailed}>
                  ✕ {PHASE_LABELS[phase]}
                </span>
              ) : (
                <span key={phase}>{PHASE_LABELS[phase]}</span>
              ),
            )}
          </div>
        </div>
      )}
      {job.status === "running" && (
        <div className={s.row}>
          <Spinner />
          <span className={s.jobRunningText}>
            {job.phase ? (
              <>
                Phase: <strong>{PHASE_LABELS[job.phase]}</strong>
              </>
            ) : (
              "Starting"
            )}
          </span>
        </div>
      )}
      {job.status === "done" && intensity === "passive" && (
        <span className={s.jobKind}>Passive scan: no active phase, no attacks sent.</span>
      )}
    </JobFrame>
  );
}

/** The target's name, which leads to it unless it was deleted. */
export function TargetLink({
  projectId,
  projectName,
  target,
}: {
  projectId: string;
  projectName: string;
  target: Target;
}) {
  const now = useTarget(projectId, target.id);
  if (now.data === null) return target.name;
  return <Link to={`/projects/${projectName}/targets/${target.id}`}>{target.name}</Link>;
}

/** The scope as it was at launch, whatever happened to the target since. */
export function ScopeUsed({
  projectId,
  projectName,
  target,
  launchedAt,
  signsIn,
}: {
  projectId: string;
  projectName: string;
  target: Target;
  launchedAt: string;
  /** It uses the sign-in hosts too. */
  signsIn: boolean;
}) {
  const now = useTarget(projectId, target.id);
  const { recorded_by: by, recorded_at: at } = target.authorisation;
  return (
    <section className={s.section} aria-labelledby="scope-title">
      <div className={s.sectionHead}>
        <h2 id="scope-title" className={s.sectionTitle}>
          Scope used by this scan
        </h2>
        <span className={s.jobKind}>
          Authorised by {by.username} · {formatDate(at)}
        </span>
      </div>
      <Notice tone="info" icon="info">
        The scope{signsIn && " and sign-in hosts"} at launch,{" "}
        {formatDateTime(launchedAt).replace("Today", "today")}.{" "}
        {now.data === null && "The target was deleted later; this scan is not affected."}
        {now.data &&
          !sameTarget(now.data, target, signsIn) &&
          "The target was edited later; this scan is not affected. "}
        {now.data && (
          <Link to={`/projects/${projectName}/targets/${target.id}`}>Current target</Link>
        )}
      </Notice>
      <ScopeView scope={target.scope} limits={target} />
    </section>
  );
}

/** The requests that were not let through (design: ScanDetail03). */
export function BlockedRequests({ scan }: { scan: Scan }) {
  const [reason, setReason] = useState<BlockedReason | null>(null);
  const [page, setPage] = useState(0);
  const blocked = scan.jobs.reduce((n, j) => n + (j.requests?.blocked ?? 0), 0);
  const requests = useBlockedRequests(scan, blocked, reason, page);
  const list = requests.data;
  const first = page * BLOCKED_PAGE;
  const passive = scan.intensity !== "full";

  return (
    <section className={s.section} aria-labelledby="blocked-title">
      <h2 id="blocked-title" className={s.sectionTitle}>
        Blocked requests · {formatCount(blocked)}
      </h2>
      <span className={s.footnote}>
        Requests ZAP tried outside the scope. whisker stopped them before they left. This shows the
        limits worked; it is not an error.
        {isActive(scan.status) && " The list appears when the scan ends."}
      </span>
      {requests.isError && !list && (
        <Notice tone="error" icon="alert">
          The blocked requests could not be loaded. Reload the page to try again.
        </Notice>
      )}
      {list?.reasons.length === 0 && (
        <span className={s.footnote}>The list of these requests is not available.</span>
      )}
      {list && list.reasons.length > 0 && (
        <>
          <div className={a.filters}>
            <Select
              label="Reason"
              fieldClassName={a.filterField}
              small
              width={310}
              value={reason ?? ""}
              onChange={(e) => {
                setReason(list.reasons.find((r) => r === e.target.value) ?? null);
                setPage(0);
              }}
            >
              <option value="">All reasons</option>
              {list.reasons.map((r) => (
                <option key={r} value={r}>
                  {blockedReasonText(r, passive)}
                </option>
              ))}
            </Select>
            <span className={s.footnote}>
              Grouped by URL and reason
              {!reason &&
                list.total >= MAX_GROUPS &&
                ` · only the first ${formatCount(MAX_GROUPS)}`}
            </span>
          </div>
          <div className={a.tableWrap}>
            <table className={a.table}>
              <thead>
                <tr>
                  <th scope="col">Method</th>
                  <th scope="col">URL</th>
                  <th scope="col">Reason</th>
                  <th scope="col" className={s.num}>
                    Count
                  </th>
                </tr>
              </thead>
              <tbody>
                {list.requests.map((r) => (
                  <tr key={`${r.method} ${r.reason} ${r.url}`}>
                    <td className={s.factMono}>{r.method || "—"}</td>
                    <td>
                      <span className={s.blockedUrl} title={r.url}>
                        <bdi>{r.url}</bdi>
                      </span>
                    </td>
                    <td>{blockedReasonText(r.reason, passive)}</td>
                    <td className={s.num}>{formatCount(r.count)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className={a.pager}>
            <p className={a.footer} aria-live="polite">
              {`Showing ${first + 1}–${first + list.requests.length} of ${formatCount(list.total)} ${list.total === 1 ? "URL" : "URLs"}`}
              {!reason && ` · ${formatCount(blocked)} ${blocked === 1 ? "request" : "requests"}`}
            </p>
            <div className={a.pagerButtons}>
              <Button
                variant="secondary"
                className={a.pagerButton}
                disabled={page === 0}
                onClick={() => setPage(page - 1)}
              >
                Previous
              </Button>
              <Button
                variant="secondary"
                className={a.pagerButton}
                disabled={first + BLOCKED_PAGE >= list.total}
                onClick={() => setPage(page + 1)}
              >
                Next
              </Button>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

/** The most groups the API keeps of a scan. */
const MAX_GROUPS = 1000;

import { useState } from "react";
import { useNavigate, useParams } from "react-router";

import { Button, cx, Notice } from "../components/ui.tsx";
import { loginTestPage } from "../features/logintests/location.ts";
import { canAnalyse, formatDate, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { useScan, useUpload } from "../features/scans/api.ts";
import {
  formatAbsolute,
  formatCount,
  formatDateTime,
  formatDuration,
  formatSeconds,
  INTENSITY_LABELS,
  isActive,
  listNames,
  MODE_LABELS,
  phaseText,
  REJECTIONS,
  TOOLS,
  type CodeUpload,
  type Scan,
  type ScanTool,
  startError,
  startErrorAdvice,
} from "../features/scans/format.ts";
import { JobCard, Person, StatusChip } from "../features/scans/parts.tsx";
import { RoutesPanel } from "../features/scans/RoutesPanel.tsx";
import { CancelScanDialog } from "../features/scans/ScanDialogs.tsx";
import s from "../features/scans/scans.module.css";
import { BlockedRequests, ScopeUsed, TargetLink, ZapCard } from "../features/scans/TargetScan.tsx";
import { SignInHosts } from "../features/targets/parts.tsx";
import { METHODS } from "../features/testusers/format.ts";

/** The tools of the code whose results ZAP waits for in a white box scan (F-009). */
const BEFORE_ZAP: ScanTool[] = ["opengrep", "trivy-secrets"];

/** Scan detail and progress (designs: ScanDetail, 0.1 frame and states, ScanDetail03 to 05). */
export function ScanDetailPage() {
  const { project, me } = useProjectContext();
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const scan = useScan(project.id, scanId);
  const [cancelling, setCancelling] = useState(false);
  const [showRoutes, setShowRoutes] = useState(false);
  const data = scan.data ?? null;
  // The upload tells a queued job whether it waits for extraction, and a
  // rejected scan why its archive was refused.
  const needsUpload =
    data?.upload !== undefined &&
    (data.status === "queued" || data.fail_reason === "upload_rejected");
  const upload = useUpload(project.id, needsUpload ? (data.upload?.id ?? null) : null);

  if (scan.isPending) return null;
  if (!data) {
    return (
      <Notice tone="error" icon="alert">
        {scan.isError
          ? "The scan could not be loaded. Reload the page to try again."
          : "This scan does not exist, or you do not have access to it."}
      </Notice>
    );
  }

  // Cancelling stops work and changes nothing else, so it is allowed on
  // archived projects too (F-004).
  const canCancel = isActive(data.status) && canAnalyse(project, me);
  // undefined while the upload loads, so no job claims a reason too early.
  const uploadData = needsUpload ? upload.data : null;
  const routes = data.jobs.find((j) => j.routes)?.routes;
  const white = data.mode === "white_box";
  const onTarget = data.jobs.filter((j) => j.tool === "zap");
  const onCode = data.jobs.filter((j) => j.tool !== "zap");
  const zapCards = onTarget.map((job) => (
    <ZapCard
      key={job.tool}
      job={job}
      waitsFor={onCode
        .filter((j) => BEFORE_ZAP.includes(j.tool) && isActive(j.status))
        .map((j) => j.tool)}
      intensity={data.intensity ?? "passive"}
      user={data.test_user}
      loginTest={
        data.target && data.test_user && canAnalyse(project, me) && !isArchived(project)
          ? loginTestPage(project.name, {
              targetId: data.target.id,
              testUserId: data.test_user.id,
            })
          : null
      }
    />
  ));

  return (
    <>
      <div className={s.scanHead}>
        <div className={s.scanTitleRow}>
          <div className={s.scanTitle}>
            <h2>Scan #{data.number}</h2>
            <StatusChip status={data.status} />
          </div>
          <div className={s.headButtons}>
            {canCancel && (
              <Button variant="secondary" icon="stop" onClick={() => setCancelling(true)}>
                Cancel scan
              </Button>
            )}
            <Button
              icon="arrowRight"
              onClick={() => void navigate(`/projects/${project.name}/findings?scan=${data.id}`)}
            >
              View findings
            </Button>
          </div>
        </div>
        <Facts scan={data} projectName={project.name} />
      </div>
      <ScanNotice scan={data} upload={uploadData ?? null} />
      {data.upload && (
        <>
          <h2 className={s.toolsTitle}>Tools</h2>
          <div className={s.jobs}>
            {onCode.map((job) => (
              <JobCard
                key={job.tool}
                job={job}
                upload={uploadData}
                onRoutes={() => setShowRoutes(true)}
              />
            ))}
          </div>
        </>
      )}
      {data.target && (
        <>
          <div className={white ? s.whiteColumns : s.targetColumns}>
            {zapCards}
            <div className={s.targetColumn}>
              <ScopeUsed
                projectId={project.id}
                projectName={project.name}
                target={data.target}
                launchedAt={data.created_at}
                signsIn={data.test_user !== undefined}
              />
              {data.test_user && <SignInHosts hosts={data.target.scope.sign_in_hosts} />}
            </div>
          </div>
          {data.jobs.some((job) => job.requests) && <BlockedRequests key={data.id} scan={data} />}
        </>
      )}
      {showRoutes && routes && (
        <RoutesPanel scan={data} routes={routes} onClose={() => setShowRoutes(false)} />
      )}
      {cancelling && (
        <CancelScanDialog projectId={project.id} scan={data} onClose={() => setCancelling(false)} />
      )}
    </>
  );
}

function Facts({ scan, projectName }: { scan: Scan; projectName: string }) {
  let duration = "—";
  if (scan.started_at && scan.finished_at) {
    duration = formatDuration(scan.started_at, scan.finished_at);
  } else if (scan.started_at && scan.status === "running") {
    duration = `${formatDuration(scan.started_at, new Date().toISOString())} so far`;
  }
  return (
    <dl
      className={cx(
        s.facts,
        scan.target && s.factsTarget,
        (scan.test_user ?? scan.mode === "white_box") && s.factsSignedIn,
      )}
    >
      <div className={s.fact}>
        <dt>Mode</dt>
        <dd>{MODE_LABELS[scan.mode]}</dd>
      </div>
      {scan.target && (
        <div className={s.fact}>
          <dt>Intensity</dt>
          <dd>{scan.intensity ? INTENSITY_LABELS[scan.intensity] : "—"}</dd>
        </div>
      )}
      {scan.upload && (
        <div className={s.fact}>
          <dt>{scan.target ? "Source code" : "Input"}</dt>
          <dd className={s.factMono}>{scan.upload.file_name}</dd>
        </div>
      )}
      {scan.target && (
        <>
          <div className={s.fact}>
            <dt>Target</dt>
            <dd className={s.factMono}>
              <TargetLink
                projectId={scan.project_id}
                projectName={projectName}
                target={scan.target}
              />
            </dd>
          </div>
          {!scan.test_user && scan.mode === "white_box" && (
            <div className={s.fact}>
              <dt>Test user</dt>
              <dd>Without signing in</dd>
            </div>
          )}
          {scan.test_user && (
            <>
              <div className={s.fact}>
                <dt>Test user</dt>
                <dd className={s.anywhere}>{scan.test_user.name}</dd>
              </div>
              <div className={s.fact}>
                <dt>Method</dt>
                <dd>{METHODS[scan.test_user.method].title}</dd>
              </div>
            </>
          )}
        </>
      )}
      <div className={s.fact}>
        <dt>Launched by</dt>
        <dd>
          <Person user={scan.launched_by} />
        </dd>
      </div>
      <div className={s.fact}>
        <dt>Started</dt>
        <dd>{scan.started_at ? formatDateTime(scan.started_at) : "—"}</dd>
      </div>
      <div className={s.fact}>
        <dt>Finished</dt>
        <dd>{scan.finished_at ? formatDateTime(scan.finished_at) : "—"}</dd>
      </div>
      <div className={s.fact}>
        <dt>Duration</dt>
        <dd>{duration}</dd>
      </div>
    </dl>
  );
}

/** Scan-level states (design: ScanDetail, Scan level states). */
function ScanNotice({ scan, upload }: { scan: Scan; upload: CodeUpload | null }) {
  // A rejected archive's files are deleted as part of the rejection.
  const deletedAt = scan.upload?.files_deleted_at;
  const codeDeleted = deletedAt && scan.fail_reason !== "upload_rejected" && (
    <Notice tone="info" icon="archive">
      The code of this scan was deleted on {formatDate(deletedAt)}. Findings are kept.
    </Notice>
  );
  const status = startError(scan);
  const session = scan.jobs.find((j) => j.session)?.session;
  return (
    <>
      <StateNotice scan={scan} upload={upload} />
      {session?.lost_seconds !== undefined && (
        <Notice tone="warning" icon="alert">
          <strong>The session was lost for {formatSeconds(session.lost_seconds)}.</strong>{" "}
          {session.state === "signed_in"
            ? "whisker signed in again, but some pages may have been tested without a session."
            : "Some pages may have been tested without a session."}{" "}
          Findings from that time say so.
        </Notice>
      )}
      {status !== null && (
        <Notice tone="warning" icon="alert">
          <strong>The start URL answered {status}.</strong> {startErrorAdvice(status)}
        </Notice>
      )}
      {codeDeleted}
    </>
  );
}

const unfinished = (tools: string[]) =>
  `${listNames(tools)} found nothing because ${tools.length === 1 ? "it" : "they"} did not finish.`;

function StateNotice({ scan, upload }: { scan: Scan; upload: CodeUpload | null }) {
  if (scan.status === "failed" && scan.fail_reason === "upload_rejected") {
    const reason = upload?.reject_reason;
    return (
      <Notice tone="error" icon="alert">
        <strong>Upload rejected{reason ? `: ${REJECTIONS[reason].label}` : ""}.</strong>{" "}
        {reason ? `${REJECTIONS[reason].detail} ` : ""}No tool ran.
      </Notice>
    );
  }
  if (scan.status === "failed") {
    const failed = scan.jobs.filter((j) => j.status === "failed").map((j) => TOOLS[j.tool].label);
    const done = scan.jobs.filter((j) => j.status === "done").map((j) => TOOLS[j.tool].label);
    const total = scan.jobs.length;
    // The time limit and a lost session keep what was found until then.
    const partial = scan.jobs.find((j) => j.partial);
    if (partial) {
      const found = partial.findings ?? 0;
      const tool = TOOLS[partial.tool].label;
      const others = failed.filter((t) => t !== tool);
      return (
        <Notice tone="warning" icon="alert">
          {partial.fail_reason === "session_lost" ? (
            <>
              <strong>Session lost, partial findings.</strong> {tool} stopped so it would not go on
              without a session.
            </>
          ) : (
            <>
              <strong>Partial results.</strong> {tool} reached the time limit
              {phaseText(partial.phase)}.
            </>
          )}{" "}
          {found === 0
            ? "It had found nothing until then."
            : `The ${formatCount(found)} ${found === 1 ? "finding" : "findings"} found so far ${found === 1 ? "is" : "are"} kept.`}
          {others.length > 0 && ` ${unfinished(others)}`}
        </Notice>
      );
    }
    return (
      <Notice tone="warning" icon="alert">
        <strong>
          {failed.length} of {total} {total === 1 ? "tool" : "tools"} failed.
        </strong>{" "}
        {done.length > 0 && `Findings from ${listNames(done)} are kept. `}
        {unfinished(failed)}
      </Notice>
    );
  }
  if (scan.status === "cancelled") {
    return (
      <Notice tone="info" icon="ban">
        <strong>
          Cancelled{scan.cancelled_by ? ` by ${scan.cancelled_by.username}` : ""}
          {scan.finished_at ? ` on ${formatAbsolute(scan.finished_at)}` : ""}.
        </strong>{" "}
        Findings from tools that already finished are kept.
      </Notice>
    );
  }
  return null;
}

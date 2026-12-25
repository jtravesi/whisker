import { useState } from "react";
import { useNavigate, useParams } from "react-router";

import { Button, Notice } from "../components/ui.tsx";
import { canAnalyse, formatDate } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import { useScan, useUpload } from "../features/scans/api.ts";
import {
  formatAbsolute,
  formatDateTime,
  formatDuration,
  inputName,
  isActive,
  listNames,
  MODE_LABELS,
  REJECTIONS,
  TOOLS,
  type CodeUpload,
  type Scan,
} from "../features/scans/format.ts";
import { JobCard, Person, StatusChip } from "../features/scans/parts.tsx";
import { CancelScanDialog } from "../features/scans/ScanDialogs.tsx";
import s from "../features/scans/scans.module.css";

/** Scan detail and progress (design: ScanDetail, 0.1 frame and states). */
export function ScanDetailPage() {
  const { project, me } = useProjectContext();
  const { scanId = "" } = useParams();
  const navigate = useNavigate();
  const scan = useScan(project.id, scanId);
  const [cancelling, setCancelling] = useState(false);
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
        <Facts scan={data} />
      </div>
      <ScanNotice scan={data} upload={uploadData ?? null} />
      <h2 className={s.toolsTitle}>Tools</h2>
      <div className={s.jobs}>
        {data.jobs.map((job) => (
          <JobCard key={job.tool} job={job} upload={uploadData} />
        ))}
      </div>
      {cancelling && (
        <CancelScanDialog projectId={project.id} scan={data} onClose={() => setCancelling(false)} />
      )}
    </>
  );
}

function Facts({ scan }: { scan: Scan }) {
  let duration = "—";
  if (scan.started_at && scan.finished_at) {
    duration = formatDuration(scan.started_at, scan.finished_at);
  } else if (scan.started_at && scan.status === "running") {
    duration = `${formatDuration(scan.started_at, new Date().toISOString())} so far`;
  }
  return (
    <dl className={s.facts}>
      <div className={s.fact}>
        <dt>Mode</dt>
        <dd>{MODE_LABELS[scan.mode]}</dd>
      </div>
      <div className={s.fact}>
        <dt>Input</dt>
        <dd className={s.factMono}>{inputName(scan)}</dd>
      </div>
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
  return (
    <>
      <StateNotice scan={scan} upload={upload} />
      {codeDeleted}
    </>
  );
}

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
    // The time limit of a scan of a target keeps what was found until then.
    const partial = scan.jobs.filter((j) => j.partial).map((j) => TOOLS[j.tool].label);
    if (partial.length > 0) {
      return (
        <Notice tone="warning" icon="alert">
          <strong>Partial results.</strong> {listNames(partial)} reached the time limit. The
          findings until then are kept.
        </Notice>
      );
    }
    return (
      <Notice tone="warning" icon="alert">
        <strong>
          {failed.length} of {total} {total === 1 ? "tool" : "tools"} failed.
        </strong>{" "}
        {done.length > 0 && `Findings from ${listNames(done)} are kept. `}
        {`${listNames(failed)} found nothing because ${failed.length === 1 ? "it" : "they"} did not finish.`}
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

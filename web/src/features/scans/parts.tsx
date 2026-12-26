import type { ReactNode } from "react";

import { Chip, cx } from "../../components/ui.tsx";
import { Avatar } from "../projects/parts.tsx";
import {
  filesLine,
  lockfilesLine,
  formatCount,
  JOB_FAILURES,
  STATUS_LABELS,
  TOOLS,
  type CodeUpload,
  type ScanJob,
  type ScanStatus,
} from "./format.ts";
import { RoutesBox } from "./RoutesPanel.tsx";
import s from "./scans.module.css";

/** Scan and job status chips (designs: Scans, ScanDetail). */
export function StatusChip({ status }: { status: ScanStatus }) {
  const label = STATUS_LABELS[status];
  switch (status) {
    case "queued":
      return (
        <Chip tone="neutral" icon="clock">
          {label}
        </Chip>
      );
    case "running":
      return (
        <span className={s.chipSpin}>
          <Chip tone="accent" icon="running">
            {label}
          </Chip>
        </span>
      );
    case "done":
      return (
        <Chip tone="success" icon="check">
          {label}
        </Chip>
      );
    case "failed":
      return (
        <Chip tone="danger" icon="cross">
          {label}
        </Chip>
      );
    case "cancelled":
      return (
        <Chip tone="neutral" icon="ban">
          {label}
        </Chip>
      );
  }
}

/** Spinner arc on its track (designs: ScanNew Extracting, ScanDetail Running). */
export function Spinner() {
  return (
    <svg
      className={s.spinner}
      width={16}
      height={16}
      viewBox="0 0 24 24"
      fill="none"
      aria-hidden="true"
      focusable="false"
    >
      <circle className={s.spinnerTrack} cx="12" cy="12" r="9" strokeWidth={3} />
      <path className={s.spinnerArc} d="M12 3a9 9 0 019 9" strokeWidth={3} strokeLinecap="round" />
    </svg>
  );
}

/**
 * A user reference with its initials avatar. The API returns the username
 * only, so that is the name shown (as in "Created … by", iteration 1c).
 */
export function Person({ user }: { user: { id: string; username: string } }) {
  return (
    <span className={s.person}>
      <Avatar user={{ ...user, display_name: "" }} size={24} />
      <span>{user.username}</span>
    </span>
  );
}

/** A job's card: its tool, what it does and its state. */
export function JobFrame({
  job,
  kind,
  children,
}: {
  job: ScanJob;
  kind: string;
  children: ReactNode;
}) {
  const tool = TOOLS[job.tool];
  return (
    <section className={cx(s.job, job.status === "failed" && s.jobFailed)} aria-label={tool.label}>
      <div className={s.jobHead}>
        <div className={s.jobName}>
          <h3 className={s.jobTitle}>{tool.name}</h3>
          <span className={s.jobKind}>{kind}</span>
        </div>
        <StatusChip status={job.status} />
      </div>
      {children}
    </section>
  );
}

/** One card per tool job (design: ScanDetail, Tool job card states). */
export function JobCard({
  job,
  upload,
  onRoutes,
}: {
  job: ScanJob;
  /** Opens the routes of the code. */
  onRoutes: () => void;
  /**
   * The scan's upload, for a queued job, which may wait for its extraction:
   * undefined while it loads.
   */
  upload: Pick<CodeUpload, "status"> | null | undefined;
}) {
  const tool = TOOLS[job.tool];
  const failure = job.status === "failed" && job.fail_reason ? JOB_FAILURES[job.fail_reason] : null;
  const extracting = upload?.status === "uploaded" || upload?.status === "extracting";
  return (
    <JobFrame job={job} kind={tool.kind}>
      {job.status === "queued" && upload !== undefined && (
        <span className={s.jobNote}>
          {extracting ? "Waiting for the archive to be extracted" : "Waiting for a free worker"}
        </span>
      )}
      {job.status === "running" && (
        <div className={s.jobRunning}>
          <div role="progressbar" aria-label="Running" className={s.indeterminate}>
            <span />
          </div>
          <div className={s.row}>
            <Spinner />
            <span className={s.jobRunningText}>Running</span>
          </div>
        </div>
      )}
      {job.status === "done" && (
        <div className={s.jobBody}>
          <span className={s.jobCount}>
            {formatCount(job.findings ?? 0)}{" "}
            <span className={s.jobCountUnit}>{job.findings === 1 ? "finding" : "findings"}</span>
          </span>
          {job.manifests !== undefined && (
            <span className={s.jobLockfiles}>{lockfilesLine(job.manifests)}</span>
          )}
          {job.files && (
            <>
              <span className={s.jobFiles}>{filesLine(job.files)}</span>
              {tool.filesHint && <span className={s.jobHint}>{tool.filesHint}</span>}
              {job.flows_incomplete && (
                <span className={s.jobHint}>
                  The analysis between files did not finish. Flaws in JavaScript or TypeScript may
                  be missing, and none of them was marked as fixed.
                </span>
              )}
              {job.routes?.partial && (
                <span className={s.jobHint}>
                  Part of the JavaScript and TypeScript was not read for its routes, so some may be
                  missing.
                </span>
              )}
            </>
          )}
        </div>
      )}
      {job.status === "done" && job.routes && <RoutesBox routes={job.routes} onOpen={onRoutes} />}
      {job.status === "failed" && (
        <div className={s.failure}>
          <span className={s.failureLabel}>{failure?.label ?? "Failed"}</span>
          {failure && <span className={s.jobNote}>{failure.hint}</span>}
        </div>
      )}
      {job.status === "cancelled" && (
        <span className={s.jobNote}>Stopped before it finished. No findings from this tool.</span>
      )}
    </JobFrame>
  );
}

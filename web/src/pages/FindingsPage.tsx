import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Notice } from "../components/ui.tsx";
import { useScanFindings } from "../features/findings/api.ts";
import s from "../features/findings/findings.module.css";
import {
  CONFIDENCE_LABELS,
  cweLabel,
  formatScore,
  locationText,
  owaspShort,
  PAGE_SIZE,
  scores,
  toolLine,
  type Finding,
} from "../features/findings/format.ts";
import { EstimatedTag, SeverityChip } from "../features/findings/parts.tsx";
import { canAnalyse, isArchived, type Project } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import p from "../features/projects/projects.module.css";
import { Select } from "../features/projects/parts.tsx";
import { useScan, useScans } from "../features/scans/api.ts";
import {
  formatAbsolute,
  formatCount,
  isActive,
  listNames,
  STATUS_LABELS,
  TOOLS,
  type Scan,
  type ScanJob,
} from "../features/scans/format.ts";
import a from "../features/users/admin.module.css";

/**
 * Findings tab, the project's landing tab (design: Findings, 0.1 frame and
 * states): the findings of one scan, most severe first. The newest finished
 * scan is shown unless ?scan= names another (docs/specs.md, F-004).
 */
export function FindingsPage() {
  const { project, me } = useProjectContext();
  const [params, setParams] = useSearchParams();
  // The selector offers the newest page of scans (50).
  const scans = useScans(project.id, 0);
  const requested = params.get("scan");
  const list = scans.data?.scans ?? [];
  const listed = requested ? list.find((x) => x.id === requested) : undefined;
  // A scan older than the newest page, from a link.
  const older = useScan(
    project.id,
    requested ?? "",
    Boolean(requested) && scans.isSuccess && !listed,
  );

  if (scans.isPending || (older.isLoading && !listed)) return null;
  if (!scans.data) {
    return (
      <Notice tone="error" icon="alert">
        The scans could not be loaded. Reload the page to try again.
      </Notice>
    );
  }

  const base = `/projects/${project.name}`;
  if (scans.data.total === 0) {
    return <NoScans canLaunch={canAnalyse(project, me) && !isArchived(project)} base={base} />;
  }

  if (requested && !listed && !older.data) {
    // Never fall back to another scan: the URL names this one.
    return (
      <Notice tone="error" icon="alert">
        {older.isError
          ? "The scan could not be loaded. Reload the page to try again."
          : "This scan does not exist, or you do not have access to it."}{" "}
        <Link to={`${base}/findings`}>Show the latest scan</Link>
      </Notice>
    );
  }
  const finished = list.filter((x) => !isActive(x.status));
  const selected = listed ?? older.data ?? finished[0] ?? null;
  // Active scans are listed newest first.
  const newestActive = list.find((x) => isActive(x.status)) ?? null;

  if (!selected) {
    // Only queued or running scans so far (described, not drawn).
    return newestActive && <ActiveNotice scan={newestActive} base={base} first />;
  }

  const options = finished.some((x) => x.id === selected.id) ? finished : [selected, ...finished];
  const newer = newestActive && newestActive.number > selected.number ? newestActive : null;

  return (
    <>
      <div className={s.scanBar}>
        <Select
          label="Scan"
          fieldClassName={s.scanField}
          width={330}
          value={selected.id}
          onChange={(e) => setParams({ scan: e.target.value })}
        >
          {options.map((x) => (
            <option key={x.id} value={x.id}>
              {scanOption(x)}
            </option>
          ))}
        </Select>
        <Link to={`${base}/scans/${selected.id}`} className={s.link}>
          Scan details
        </Link>
      </div>
      {isActive(selected.status) ? (
        <ActiveNotice scan={selected} base={base} first />
      ) : (
        <>
          {newer && <ActiveNotice scan={newer} base={base} showing={selected} />}
          <SelectedNotice scan={selected} />
          <ScanFindings key={selected.id} project={project} scan={selected} />
        </>
      )}
    </>
  );
}

/** "Scan #13 · 19 Dec 2026, 18:02 · Done" (design: Findings, 0.1 frame). */
function scanOption(scan: Scan): string {
  return `Scan #${scan.number} · ${formatAbsolute(scan.created_at)} · ${STATUS_LABELS[scan.status]}`;
}

function ScanFindings({ project, scan }: { project: Project; scan: Scan }) {
  const [page, setPage] = useState(0);
  const findings = useScanFindings(project.id, scan.id, page);
  const base = `/projects/${project.name}`;

  if (findings.isPending) return null;
  if (!findings.data) {
    return (
      <Notice tone="error" icon="alert">
        The findings could not be loaded. Reload the page to try again.
      </Notice>
    );
  }
  const { findings: rows, total } = findings.data;
  if (total === 0 && page === 0) return <NoFindings scan={scan} base={base} />;

  const first = rows.length ? page * PAGE_SIZE + 1 : 0;
  const last = page * PAGE_SIZE + rows.length;
  const where = `scan #${scan.number} · ${formatAbsolute(scan.created_at)}`;
  return (
    <>
      <div className={a.tableWrap}>
        <table className={a.table}>
          <thead>
            <tr>
              <th scope="col">Severity</th>
              <th scope="col">Finding</th>
              <th scope="col">Location</th>
              <th scope="col">CWE / OWASP</th>
              <th scope="col">CVSS {project.cvss_version}</th>
              <th scope="col">Confidence</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <FindingRow
                key={f.id}
                finding={f}
                project={project}
                href={`${base}/findings/${f.id}`}
              />
            ))}
          </tbody>
        </table>
      </div>
      <div className={a.pager}>
        <p className={a.footer} aria-live="polite">
          {rows.length
            ? `Showing ${first}–${last} of ${formatCount(total)} findings · ${where}`
            : `Showing 0 of ${formatCount(total)} findings · ${where}`}
        </p>
        <div className={a.pagerButtons}>
          <Button
            variant="secondary"
            className={a.pagerButton}
            disabled={page === 0}
            onClick={() => setPage((n) => n - 1)}
          >
            Previous
          </Button>
          <Button
            variant="secondary"
            className={a.pagerButton}
            disabled={last >= total}
            onClick={() => setPage((n) => n + 1)}
          >
            Next
          </Button>
        </div>
      </div>
    </>
  );
}

function FindingRow({
  finding: f,
  project,
  href,
}: {
  finding: Finding;
  project: Project;
  href: string;
}) {
  const location = locationText(f);
  const { shown } = scores(f, project.cvss_version);
  return (
    <tr>
      <td>
        <SeverityChip severity={f.severity} />
      </td>
      <td className={s.findingCell}>
        <div className={s.findingText}>
          <Link to={href} className={s.findingLink}>
            {f.title}
          </Link>
          <span className={s.toolLine}>{toolLine(f)}</span>
        </div>
      </td>
      <td>
        <span className={s.location} title={location}>
          <bdi>{location}</bdi>
        </span>
      </td>
      <td>
        <div className={s.taxonomy}>
          <span className={s.cwe}>{f.cwe.map(cweLabel).join(", ")}</span>
          <span className={s.owasp} title={f.owasp ? owaspShort(f.owasp) : undefined}>
            {f.owasp ? owaspShort(f.owasp) : "Not mapped"}
          </span>
        </div>
      </td>
      <td>
        <div className={s.scoreCell}>
          <span className={s.score}>{formatScore(shown.score)}</span>
          <EstimatedTag score={shown} />
        </div>
      </td>
      <td>{CONFIDENCE_LABELS[f.confidence]}</td>
    </tr>
  );
}

const FAILURE_PHRASES: Record<NonNullable<ScanJob["fail_reason"]>, string> = {
  timeout: "timed out",
  out_of_memory: "ran out of memory",
  tool_error: "exited with an error",
  output_too_large: "produced too much output",
};

/** Failed or cancelled selected scan (design: Findings, Failed scan with partial findings). */
function SelectedNotice({ scan }: { scan: Scan }) {
  if (scan.status === "failed" && scan.fail_reason === "upload_rejected") {
    return (
      <Notice tone="warning" icon="alert">
        <strong>Scan #{scan.number} failed: the upload was rejected.</strong> No tool ran.
      </Notice>
    );
  }
  if (scan.status === "failed") {
    const failures = scan.jobs
      .filter((j) => j.status === "failed")
      .map(
        (j) =>
          `${TOOLS[j.tool].label} ${j.fail_reason ? FAILURE_PHRASES[j.fail_reason] : "failed"}`,
      );
    return (
      <Notice tone="warning" icon="alert">
        <strong>
          Scan #{scan.number} failed{failures.length ? `: ${listNames(failures)}` : ""}.
        </strong>{" "}
        Showing findings from the tools that finished.
      </Notice>
    );
  }
  if (scan.status === "cancelled") {
    return (
      <Notice tone="info" icon="ban">
        <strong>Scan #{scan.number} was cancelled.</strong> Showing findings from the tools that
        finished.
      </Notice>
    );
  }
  return null;
}

/** A running or queued scan (design: Findings, Scan still running). */
function ActiveNotice({
  scan,
  base,
  showing,
  first = false,
}: {
  scan: Scan;
  base: string;
  showing?: Scan;
  first?: boolean;
}) {
  const state = scan.status === "queued" ? "queued" : "running";
  return (
    <Notice tone="info" icon="clock">
      Scan #{scan.number} is {state}. {showing ? `Showing scan #${showing.number}. ` : ""}
      {first ? "Its findings appear here when it finishes. " : ""}
      <Link to={`${base}/scans/${scan.id}`}>View progress</Link>
    </Notice>
  );
}

function NoScans({ canLaunch, base }: { canLaunch: boolean; base: string }) {
  const navigate = useNavigate();
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="play" size={20} />
      </span>
      <span className={p.emptyTitle}>No scans yet</span>
      <span className={p.emptyText}>Run a scan to see findings here.</span>
      {canLaunch && (
        <Button icon="plus" onClick={() => void navigate(`${base}/scans/new`)}>
          New scan
        </Button>
      )}
    </div>
  );
}

/**
 * "Opengrep and Trivy scanned 4,180 files and found nothing. 31 files were
 * skipped." Trivy reports no file counts, so alone it only "found nothing".
 */
function nothingFound(scan: Scan): string | null {
  const done = scan.jobs.filter((j) => j.status === "done");
  if (done.length === 0) return null;
  const scanned = done.reduce((n, j) => n + (j.files?.scanned ?? 0), 0);
  const skipped = done.reduce((n, j) => n + (j.files?.skipped ?? 0), 0);
  const tools = listNames([...new Set(done.map((j) => TOOLS[j.tool].name))]);
  if (!done.some((j) => j.files)) return `${tools} found nothing.`;
  let text = `${tools} scanned ${formatCount(scanned)} ${scanned === 1 ? "file" : "files"} and found nothing.`;
  if (skipped > 0) {
    text += ` ${formatCount(skipped)} ${skipped === 1 ? "file was" : "files were"} skipped.`;
  }
  return text;
}

/** Done with no findings: the file count shows the scan worked (design: Findings). */
function NoFindings({ scan, base }: { scan: Scan; base: string }) {
  const text = nothingFound(scan);
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="check" size={20} />
      </span>
      <span className={p.emptyTitle}>No findings in scan #{scan.number}</span>
      {text && <span className={p.emptyText}>{text}</span>}
      <Link to={`${base}/scans/${scan.id}`} className={s.link}>
        Scan details
      </Link>
    </div>
  );
}

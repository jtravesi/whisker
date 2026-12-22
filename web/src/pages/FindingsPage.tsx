import { useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Chip, Notice } from "../components/ui.tsx";
import { useVulnerabilities } from "../features/findings/api.ts";
import s from "../features/findings/findings.module.css";
import {
  cweLabel,
  formatScore,
  locationText,
  owaspShort,
  PAGE_SIZE,
  scores,
  toolLine,
  type FromList,
  type Vulnerability,
} from "../features/findings/format.ts";
import { EstimatedTag, SeverityChip, StatusChip } from "../features/findings/parts.tsx";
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
 * Findings tab, the project's landing tab (design: Findings): the project's
 * open vulnerabilities, or all those one scan found when ?scan= names it,
 * most severe first (docs/specs.md, F-011).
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
        <Link to={`${base}/findings`}>Show all open findings</Link>
      </Notice>
    );
  }
  const finished = list.filter((x) => !isActive(x.status));
  const latest = finished[0] ?? null;
  // Null: any scan, that is, what is open now.
  const selected = listed ?? older.data ?? null;
  // Active scans are listed newest first.
  const newestActive = list.find((x) => isActive(x.status)) ?? null;

  if (!selected && !latest) {
    // Only queued or running scans so far (described, not drawn).
    return newestActive && <ActiveNotice scan={newestActive} base={base} first />;
  }

  const options =
    !selected || finished.some((x) => x.id === selected.id) ? finished : [selected, ...finished];
  const shown = selected ?? latest;
  // An older scan can finish last: what is open now depends on it too.
  const pending =
    newestActive && (!selected || newestActive.number > selected.number) ? newestActive : null;

  return (
    <>
      <div className={s.scanBar}>
        <Select
          label="Scan"
          fieldClassName={s.scanField}
          width={330}
          value={selected?.id ?? ""}
          onChange={(e) => setParams(e.target.value ? { scan: e.target.value } : {})}
        >
          <option value="">Any</option>
          {options.map((x) => (
            <option key={x.id} value={x.id}>
              {scanOption(x)}
            </option>
          ))}
        </Select>
        {selected && (
          <Link to={`${base}/scans/${selected.id}`} className={s.link}>
            Scan details
          </Link>
        )}
      </div>
      {selected && isActive(selected.status) ? (
        <ActiveNotice scan={selected} base={base} first />
      ) : (
        <>
          {pending && <ActiveNotice scan={pending} base={base} showing={selected} />}
          {shown && <OutcomeNotice scan={shown} selected={selected !== null} />}
          <VulnerabilityTable
            key={`${project.id} ${selected?.id ?? ""}`}
            project={project}
            scan={selected}
            latest={latest}
            progress={scanProgress(list)}
          />
        </>
      )}
    </>
  );
}

/** Changes whenever a listed scan or one of its jobs finishes. */
function scanProgress(scans: Scan[]): string {
  const finished = scans.filter((x) => !isActive(x.status));
  const jobs = scans.flatMap((x) => x.jobs).filter((j) => !isActive(j.status));
  return `${finished[0]?.id ?? ""} ${finished.length} ${jobs.length}`;
}

/** "Scan #13 · 19 Dec 2026, 18:02 · Done" (design: Findings, 0.1 frame). */
function scanOption(scan: Scan): string {
  return `Scan #${scan.number} · ${formatAbsolute(scan.created_at)} · ${STATUS_LABELS[scan.status]}`;
}

/** The open vulnerabilities, or those of a scan. latest is the newest finished scan. */
function VulnerabilityTable({
  project,
  scan,
  latest,
  progress,
}: {
  project: Project;
  scan: Scan | null;
  latest: Scan | null;
  progress: string;
}) {
  const [page, setPage] = useState(0);
  const findings = useVulnerabilities(project.id, scan?.id ?? null, progress, page);
  const base = `/projects/${project.name}`;

  if (findings.isPending) return null;
  if (!findings.data) {
    return (
      <Notice tone="error" icon="alert">
        The findings could not be loaded. Reload the page to try again.
      </Notice>
    );
  }
  const { vulnerabilities: rows, total } = findings.data;
  const empty = scan ?? latest;
  if (total === 0 && page === 0 && empty) {
    // The newest finished scan did find some: a later job has fixed them.
    if (!scan && empty.jobs.some((j) => (j.findings ?? 0) > 0)) return <NothingOpen />;
    return <NoFindings scan={empty} base={base} />;
  }

  const first = rows.length ? page * PAGE_SIZE + 1 : 0;
  const last = page * PAGE_SIZE + rows.length;
  const which = scan ? `scan #${scan.number} · ${formatAbsolute(scan.created_at)}` : "Open";
  const count = rows.length ? `${first}–${last}` : "0";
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
              <th scope="col">Status</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((f) => (
              <VulnerabilityRow
                key={f.id}
                vulnerability={f}
                project={project}
                href={`${base}/findings/${f.id}`}
                scanId={scan?.id ?? null}
              />
            ))}
          </tbody>
        </table>
      </div>
      <div className={a.pager}>
        <p className={a.footer} aria-live="polite">
          Showing {count} of {formatCount(total)} vulnerabilities · {which} · most severe first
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

function VulnerabilityRow({
  vulnerability: f,
  project,
  href,
  scanId,
}: {
  vulnerability: Vulnerability;
  project: Project;
  href: string;
  scanId: string | null;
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
          <span className={s.findingTitle}>
            {/* The scan lets the page's back link return to this list. */}
            <Link to={href} state={{ scanId } satisfies FromList} className={s.findingLink}>
              {f.title}
            </Link>
            {f.new && <Chip tone="accent">New</Chip>}
          </span>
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
      <td>
        <StatusChip status={f.status} />
      </td>
    </tr>
  );
}

const FAILURE_PHRASES: Record<NonNullable<ScanJob["fail_reason"]>, string> = {
  timeout: "timed out",
  out_of_memory: "ran out of memory",
  tool_error: "exited with an error",
  output_too_large: "produced too much output",
};

/**
 * Why the selected scan, or the newest finished one when none is selected,
 * is incomplete (design: Findings, Failed scan with partial findings).
 */
function OutcomeNotice({ scan, selected }: { scan: Scan; selected: boolean }) {
  // Without a selection, earlier scans fill in for the tools that failed.
  const rest =
    selected || scan.number === 1
      ? "Showing findings from the tools that finished."
      : "Findings of the tools that did not finish are from earlier scans.";
  if (scan.status === "failed" && scan.fail_reason === "upload_rejected") {
    return (
      <Notice tone="warning" icon="alert">
        <strong>Scan #{scan.number} failed: the upload was rejected.</strong> No tool ran.
        {!selected && scan.number > 1 && " Showing findings from earlier scans."}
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
        {rest}
      </Notice>
    );
  }
  if (scan.status === "cancelled") {
    return (
      <Notice tone="info" icon="ban">
        <strong>Scan #{scan.number} was cancelled.</strong> {rest}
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
  showing?: Scan | null;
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

/** Everything found so far is fixed (not drawn). */
function NothingOpen() {
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="check" size={20} />
      </span>
      <span className={p.emptyTitle}>No open findings</span>
      <span className={p.emptyText}>Everything found in this project is fixed.</span>
    </div>
  );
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

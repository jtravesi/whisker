import { Link } from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Button, cx, SrOnly } from "../../components/ui.tsx";
import p from "../projects/projects.module.css";
import a from "../users/admin.module.css";
import {
  formatCount,
  formatDateTime,
  formatDuration,
  inputNames,
  isActive,
  MODE_LABELS,
  PAGE_SIZE,
  SCAN_FAIL_LABELS,
  TOOLS,
  totalFindings,
  type Scan,
} from "./format.ts";
import { Person, StatusChip } from "./parts.tsx";
import s from "./scans.module.css";

/** At most this many tool tags per row; the rest become "+N" (design: Scans). */
const MAX_TAGS = 2;

/** A scan with the project it belongs to. */
export interface ListedScan {
  scan: Scan;
  project: { name: string };
}

/** The table of the scan lists (design: Scans). */
export function ScanTable({
  rows,
  showProject = false,
  inPanel = false,
  onCancel,
}: {
  rows: ListedScan[];
  /** Adds the Project column. */
  showProject?: boolean;
  /** Inside a panel, which leaves it less room (design: Dashboard). */
  inPanel?: boolean;
  /** Adds an Actions column with Cancel scan. */
  onCancel?: ((scan: Scan) => void) | undefined;
}) {
  return (
    <div className={a.tableWrap}>
      <table className={cx(a.table, showProject && s.withProject, inPanel && s.inPanel)}>
        <thead>
          <tr>
            <th scope="col">Scan</th>
            <th scope="col">Status</th>
            <th scope="col">Mode</th>
            {showProject && <th scope="col">Project</th>}
            <th scope="col">Tools</th>
            <th scope="col">Input · test user</th>
            <th scope="col">Launched by</th>
            <th scope="col">Started · duration</th>
            <th scope="col" className={s.num}>
              Findings
            </th>
            {onCancel && (
              <th scope="col">
                <SrOnly>Actions</SrOnly>
              </th>
            )}
          </tr>
        </thead>
        <tbody>
          {rows.map(({ scan, project }) => (
            <ScanRow
              key={scan.id}
              scan={scan}
              project={project}
              showProject={showProject}
              onCancel={onCancel ? () => onCancel(scan) : null}
            />
          ))}
        </tbody>
      </table>
    </div>
  );
}

function ScanRow({
  scan,
  project,
  showProject,
  onCancel,
}: {
  scan: Scan;
  project: ListedScan["project"];
  showProject: boolean;
  onCancel: (() => void) | null;
}) {
  const findings = totalFindings(scan);
  // Both Trivy tools show as one "Trivy".
  const names = [...new Set(scan.tools.map((t) => TOOLS[t].name))];
  const tags = names.slice(0, MAX_TAGS);
  const more = names.length - tags.length;
  let sub = "—";
  if (scan.status === "running") sub = "running";
  else if (scan.started_at && scan.finished_at) {
    sub = formatDuration(scan.started_at, scan.finished_at);
  }
  return (
    <tr>
      <td>
        <Link to={`/projects/${project.name}/scans/${scan.id}`} className={s.scanLink}>
          #{scan.number}
        </Link>
      </td>
      <td>
        <div className={s.statusCell}>
          <StatusChip status={scan.status} />
          {scan.status === "failed" && scan.fail_reason && (
            <span className={s.reason}>{SCAN_FAIL_LABELS[scan.fail_reason]}</span>
          )}
        </div>
      </td>
      <td>
        <div className={s.started}>
          <span>{MODE_LABELS[scan.mode]}</span>
          {scan.target && (
            <span className={s.targetName} title={scan.target.name}>
              {scan.target.name}
            </span>
          )}
        </div>
      </td>
      {showProject && (
        <td>
          <Link to={`/projects/${project.name}`} className={s.project} title={project.name}>
            {project.name}
          </Link>
        </td>
      )}
      <td>
        <div className={s.tags}>
          {tags.map((t) => (
            <span key={t} className={s.tag}>
              {t}
            </span>
          ))}
          {more > 0 && <span className={s.tag}>+{more}</span>}
        </div>
      </td>
      <td>
        {inputNames(scan).map((name) => (
          <span key={name} className={s.input} title={name}>
            <bdi>{name}</bdi>
          </span>
        ))}
        {scan.test_user && (
          <span className={s.testUser} title={scan.test_user.name}>
            as {scan.test_user.name}
          </span>
        )}
      </td>
      <td>
        <Person user={scan.launched_by} />
      </td>
      <td>
        <div className={s.started}>
          <span className={s.startedDate}>
            {scan.started_at ? formatDateTime(scan.started_at) : "—"}
          </span>
          <span className={s.startedSub}>{sub}</span>
        </div>
      </td>
      <td className={s.num}>{findings === null ? "—" : formatCount(findings)}</td>
      {onCancel && (
        <td>
          {isActive(scan.status) && (
            <Button variant="secondary" icon="stop" className={s.smallButton} onClick={onCancel}>
              Cancel scan
            </Button>
          )}
        </td>
      )}
    </tr>
  );
}

/** "Showing 1–5 of 48 scans in 3 projects · newest first", Previous and Next. */
export function ScanPager({
  shown,
  total,
  projects,
  page,
  onPage,
}: {
  /** The rows of this page. */
  shown: number;
  total: number;
  /** How many projects they belong to, on the page of all projects. */
  projects?: number;
  page: number;
  onPage: (page: number) => void;
}) {
  const first = page * PAGE_SIZE;
  const where =
    projects === undefined ? "" : ` in ${projects} ${projects === 1 ? "project" : "projects"}`;
  return (
    <div className={a.pager}>
      <p className={a.footer} aria-live="polite">
        {shown
          ? `Showing ${first + 1}–${first + shown} of ${total} scans${where} · newest first`
          : `Showing 0 of ${total} scans${where}`}
      </p>
      <div className={a.pagerButtons}>
        <Button
          variant="secondary"
          className={a.pagerButton}
          disabled={page === 0}
          onClick={() => onPage(page - 1)}
        >
          Previous
        </Button>
        <Button
          variant="secondary"
          className={a.pagerButton}
          disabled={first + shown >= total || shown === 0}
          onClick={() => onPage(page + 1)}
        >
          Next
        </Button>
      </div>
    </div>
  );
}

/** Design: Scans, No filter matches. */
export function NoScanMatch({ onClear }: { onClear: () => void }) {
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="search" size={20} />
      </span>
      <span className={p.emptyTitle}>No scans match these filters</span>
      <span className={p.emptyText}>Change or clear the filters.</span>
      <Button variant="secondary" onClick={onClear}>
        Clear filters
      </Button>
    </div>
  );
}

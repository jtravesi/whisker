import { useState } from "react";
import { Link, useNavigate } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Notice, SrOnly } from "../components/ui.tsx";
import { canAnalyse, canManage, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import p from "../features/projects/projects.module.css";
import { useProjectCode, useScans } from "../features/scans/api.ts";
import {
  formatBytes,
  formatCount,
  formatDateTime,
  formatDuration,
  isActive,
  MODE_LABELS,
  PAGE_SIZE,
  SCAN_FAIL_LABELS,
  TOOLS,
  totalFindings,
  type DeletedCode,
  type Scan,
} from "../features/scans/format.ts";
import { Person, StatusChip } from "../features/scans/parts.tsx";
import { CancelScanDialog, DeleteCodeDialog, deletedText } from "../features/scans/ScanDialogs.tsx";
import s from "../features/scans/scans.module.css";
import a from "../features/users/admin.module.css";

/** At most this many tool tags per row; the rest become "+N" (design: Scans). */
const MAX_TAGS = 2;

type DialogState = { kind: "cancel"; scan: Scan } | { kind: "delete" } | null;

/** Scans tab of a project (design: Scans, 0.1 frame and states). */
export function ScansPage() {
  const { project, me } = useProjectContext();
  const [page, setPage] = useState(0);
  const [dialog, setDialog] = useState<DialogState>(null);
  const [deleted, setDeleted] = useState<DeletedCode | null>(null);
  const scans = useScans(project.id, page);
  const manager = canManage(project, me);
  const archived = isArchived(project);
  // A running scan of an archived project can still be cancelled from the
  // list (design: Scans, Archived project); otherwise from its detail page.
  const cancelHere = archived && canAnalyse(project, me);

  if (scans.isPending) return null;
  if (!scans.data) {
    return (
      <Notice tone="error" icon="alert">
        The scans could not be loaded. Reload the page to try again.
      </Notice>
    );
  }
  const { scans: rows, total } = scans.data;
  const first = rows.length ? page * PAGE_SIZE + 1 : 0;
  const last = page * PAGE_SIZE + rows.length;
  const base = `/projects/${project.name}/scans`;

  return (
    <>
      {total === 0 && page === 0 ? (
        <NoScans
          canLaunch={canAnalyse(project, me) && !archived}
          viewer={!canAnalyse(project, me)}
          base={base}
        />
      ) : (
        <>
          <div className={a.tableWrap}>
            <table className={a.table}>
              <thead>
                <tr>
                  <th scope="col">Scan</th>
                  <th scope="col">Status</th>
                  <th scope="col">Mode</th>
                  <th scope="col">Tools</th>
                  <th scope="col">Input</th>
                  <th scope="col">Launched by</th>
                  <th scope="col">Started · duration</th>
                  <th scope="col" className={s.num}>
                    Findings
                  </th>
                  {cancelHere && (
                    <th scope="col">
                      <SrOnly>Actions</SrOnly>
                    </th>
                  )}
                </tr>
              </thead>
              <tbody>
                {rows.map((scan) => (
                  <ScanRow
                    key={scan.id}
                    scan={scan}
                    href={`${base}/${scan.id}`}
                    onCancel={cancelHere ? () => setDialog({ kind: "cancel", scan }) : null}
                  />
                ))}
              </tbody>
            </table>
          </div>
          <div className={a.pager}>
            <p className={a.footer} aria-live="polite">
              {rows.length
                ? `Showing ${first}–${last} of ${total} scans · newest first`
                : `Showing 0 of ${total} scans`}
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
      )}
      {deleted && (
        <Notice tone="success" icon="check">
          {deletedText(deleted)}
        </Notice>
      )}
      {manager && <CodeBar projectId={project.id} onDelete={() => setDialog({ kind: "delete" })} />}
      {dialog?.kind === "cancel" && (
        <CancelScanDialog
          projectId={project.id}
          scan={dialog.scan}
          onClose={() => setDialog(null)}
        />
      )}
      {dialog?.kind === "delete" && (
        <DeleteCodeDialog
          project={project}
          onClose={() => setDialog(null)}
          onDeleted={setDeleted}
        />
      )}
    </>
  );
}

function ScanRow({
  scan,
  href,
  onCancel,
}: {
  scan: Scan;
  href: string;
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
        <Link to={href} className={s.scanLink}>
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
      <td>{MODE_LABELS[scan.mode]}</td>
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
        <span className={s.input} title={scan.upload.file_name}>
          <bdi>{scan.upload.file_name}</bdi>
        </span>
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

function NoScans({
  canLaunch,
  viewer,
  base,
}: {
  canLaunch: boolean;
  viewer: boolean;
  base: string;
}) {
  const navigate = useNavigate();
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="play" size={20} />
      </span>
      <span className={p.emptyTitle}>No scans yet</span>
      {canLaunch && (
        <>
          <span className={p.emptyText}>Upload source code to run the first scan.</span>
          <Button icon="plus" onClick={() => void navigate(`${base}/new`)}>
            New scan
          </Button>
        </>
      )}
      {viewer && (
        <span className={p.emptyText}>
          A Manager or Analyst of this project can run the first scan.
        </span>
      )}
    </div>
  );
}

/** "Uploaded code" bar, Managers only, also on archived projects (design: Scans). */
function CodeBar({ projectId, onDelete }: { projectId: string; onDelete: () => void }) {
  const code = useProjectCode(projectId);
  if (!code.data) return null;
  const { archives, bytes, retention_days: days } = code.data;
  return (
    <div className={s.codeBar}>
      <span className={s.codeBarText}>
        <Icon name="archive" size={18} />
        {archives > 0
          ? `Uploaded code: ${formatCount(archives)} archive${archives === 1 ? "" : "s"} · ${formatBytes(bytes)} · kept ${days} day${days === 1 ? "" : "s"} after each scan`
          : "No uploaded code"}
      </span>
      <Button
        variant="secondary"
        icon="trash"
        className={s.smallButton}
        disabled={archives === 0}
        onClick={onDelete}
      >
        Delete uploaded code…
      </Button>
    </div>
  );
}

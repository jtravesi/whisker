import { useState } from "react";
import { useNavigate, useSearchParams } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Notice } from "../components/ui.tsx";
import { canAnalyse, canManage, isArchived } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import p from "../features/projects/projects.module.css";
import { useProjectCode, useScans } from "../features/scans/api.ts";
import {
  hasScanFilters,
  parseScanFilters,
  scanFilterParams,
  type ScanFilters,
} from "../features/scans/filters.ts";
import { formatBytes, formatCount, type DeletedCode, type Scan } from "../features/scans/format.ts";
import { CancelScanDialog, DeleteCodeDialog, deletedText } from "../features/scans/ScanDialogs.tsx";
import { ScanFilterBar } from "../features/scans/ScanFilterBar.tsx";
import { NoScanMatch, ScanPager, ScanTable } from "../features/scans/ScanTable.tsx";
import s from "../features/scans/scans.module.css";

type DialogState = { kind: "cancel"; scan: Scan } | { kind: "delete" } | null;

/** Scans tab of a project (design: Scans, Project tab and states). */
export function ScansPage() {
  const { project, me } = useProjectContext();
  const [params, setParams] = useSearchParams();
  const filters = parseScanFilters(params);
  const [dialog, setDialog] = useState<DialogState>(null);
  const [deleted, setDeleted] = useState<DeletedCode | null>(null);
  const scans = useScans(project.id, filters);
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
  const { scans: rows, total, launchers } = scans.data;
  const base = `/projects/${project.name}/scans`;
  const filtered = hasScanFilters(filters);
  const change = (next: Partial<ScanFilters>) =>
    setParams(scanFilterParams({ ...filters, page: 0, ...next }), {
      // At once, as in FindingsPage.
      flushSync: true,
    });

  return (
    <>
      {(total > 0 || filtered || scans.isPlaceholderData) && (
        <ScanFilterBar filters={filters} launchers={launchers} onChange={change} />
      )}
      {total > 0 && (
        <>
          <ScanTable
            rows={rows.map((scan) => ({ scan, project }))}
            onCancel={cancelHere ? (scan) => setDialog({ kind: "cancel", scan }) : undefined}
          />
          <ScanPager
            shown={rows.length}
            total={total}
            page={filters.page}
            onPage={(page) => change({ page })}
          />
        </>
      )}
      {total === 0 && filtered && !scans.isPlaceholderData && (
        <NoScanMatch onClear={() => setParams({})} />
      )}
      {total === 0 && !filtered && !scans.isPlaceholderData && (
        <NoScans
          canLaunch={canAnalyse(project, me) && !archived}
          viewer={!canAnalyse(project, me)}
          base={base}
        />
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

import { Link, useSearchParams } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Notice } from "../components/ui.tsx";
import { useProjects } from "../features/projects/api.ts";
import p from "../features/projects/projects.module.css";
import { useAllScans } from "../features/scans/api.ts";
import {
  hasScanFilters,
  parseScanFilters,
  scanFilterParams,
  type ScanFilters,
} from "../features/scans/filters.ts";
import { ScanFilterBar } from "../features/scans/ScanFilterBar.tsx";
import { NoScanMatch, ScanPager, ScanTable } from "../features/scans/ScanTable.tsx";
import a from "../features/users/admin.module.css";

/**
 * Scans of every project the caller can see, newest first (design: Scans,
 * global page; docs/specs.md, F-011). Scans are launched from a project.
 */
export function AllScansPage() {
  return (
    <>
      <div className={a.head}>
        <h1 className={a.title}>Scans</h1>
      </div>
      <AllScans />
    </>
  );
}

function AllScans() {
  const [params, setParams] = useSearchParams();
  const filters = parseScanFilters(params, true);
  // Archived ones too: they are listed only when chosen.
  const projects = useProjects("all");
  const project = projects.data?.find((x) => x.name === filters.project) ?? null;
  const known = filters.project === null || project !== null;
  const scans = useAllScans(project?.id ?? null, filters, projects.data !== undefined && known);

  if (projects.isPending) return null;
  if (!projects.data) return <LoadError />;
  if (!known) {
    return (
      <Notice tone="error" icon="alert">
        This project does not exist, or you do not have access to it.{" "}
        <Link to="/scans">Show all projects</Link>
      </Notice>
    );
  }
  const change = (next: Partial<ScanFilters>) =>
    setParams(scanFilterParams({ ...filters, page: 0, ...next }), {
      // At once, as in FindingsPage.
      flushSync: true,
    });
  const data = scans.data;
  const filtered = hasScanFilters(filters);
  return (
    <>
      <ScanFilterBar
        filters={filters}
        projects={projects.data}
        // Not those of the project chosen before.
        launchers={data?.of === (project?.id ?? null) ? data.launchers : undefined}
        onChange={change}
      />
      {scans.isError && !data && <LoadError />}
      {data && data.total > 0 && (
        <>
          <ScanTable
            showProject
            rows={data.scans.map((scan) => ({ scan, project: scan.project }))}
          />
          <ScanPager
            shown={data.scans.length}
            total={data.total}
            projects={data.projects}
            page={filters.page}
            onPage={(page) => change({ page })}
          />
        </>
      )}
      {data?.total === 0 &&
        !scans.isPlaceholderData &&
        (filtered ? <NoScanMatch onClear={() => setParams({})} /> : <NoScans />)}
    </>
  );
}

function LoadError() {
  return (
    <Notice tone="error" icon="alert">
      The scans could not be loaded. Reload the page to try again.
    </Notice>
  );
}

/** Not drawn for this page. */
function NoScans() {
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="play" size={20} />
      </span>
      <span className={p.emptyTitle}>No scans yet</span>
      <span className={p.emptyText}>
        Scans are launched from a project. Those of all your projects appear here.
      </span>
    </div>
  );
}

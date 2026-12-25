import { Link, useSearchParams } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Notice } from "../components/ui.tsx";
import { useAllVulnerabilities } from "../features/findings/api.ts";
import { FilterBar } from "../features/findings/FilterBar.tsx";
import {
  filterParams,
  isFiltered,
  parseFilters,
  type Filters,
} from "../features/findings/filters.ts";
import { ActiveNotice, NoFindings, NoMatch, OutcomeNotice } from "../features/findings/notices.tsx";
import { SeveritySummary } from "../features/findings/parts.tsx";
import { scanProgress, VulnerabilityTable } from "../features/findings/VulnerabilityTable.tsx";
import { useProjects } from "../features/projects/api.ts";
import p from "../features/projects/projects.module.css";
import { useScan, useScans } from "../features/scans/api.ts";
import { isActive } from "../features/scans/format.ts";
import a from "../features/users/admin.module.css";

/**
 * Findings of every project the caller can see, most severe first, with
 * search and filters (design: Findings, global page; docs/specs.md, F-011).
 */
export function AllFindingsPage() {
  return (
    <>
      <div className={a.head}>
        <h1 className={a.title}>Findings</h1>
      </div>
      <AllFindings />
    </>
  );
}

function AllFindings() {
  const [params, setParams] = useSearchParams();
  const filters = parseFilters(params, true);
  // Archived ones too: they are listed only when chosen.
  const projects = useProjects("all");
  const project = projects.data?.find((x) => x.name === filters.project) ?? null;
  const projectId = project?.id ?? "";
  // The Scan filter offers the newest page of the project's scans (50).
  const scans = useScans(projectId, undefined, project !== null);
  // Not those of the project chosen before.
  const list = (project && !scans.isPlaceholderData && scans.data?.scans) || [];
  const listed = list.find((x) => x.id === filters.scan);
  // A scan older than the newest page, from a link.
  const older = useScan(
    projectId,
    filters.scan ?? "",
    project !== null &&
      filters.scan !== null &&
      scans.isSuccess &&
      !scans.isPlaceholderData &&
      !listed,
  );
  const scan = filters.scan === null ? null : (listed ?? older.data ?? null);
  // Their progress is part of the query: wait, so as not to list twice.
  const scansSettled = scans.isError || (scans.data !== undefined && !scans.isPlaceholderData);
  const findings = useAllVulnerabilities(
    project?.id ?? null,
    filters,
    scanProgress(list),
    // A failed refresh of the projects keeps their data.
    projects.data !== undefined &&
      (filters.project === null || (project !== null && scansSettled)) &&
      (filters.scan === null || (scan !== null && !isActive(scan.status))),
  );

  if (projects.isPending) return null;
  if (!projects.data) return <LoadError />;
  if (filters.project !== null && !project) {
    return (
      <Notice tone="error" icon="alert">
        This project does not exist, or you do not have access to it.{" "}
        <Link to="/findings">Show all projects</Link>
      </Notice>
    );
  }
  if (project && filters.scan !== null && !scan) {
    if (scans.isError || older.isError) return <LoadError />;
    if (!older.isSuccess) return null;
    // Never fall back to another scan: the URL names this one.
    return (
      <Notice tone="error" icon="alert">
        This scan does not exist, or you do not have access to it.{" "}
        <Link to={{ search: new URLSearchParams({ project: project.name }).toString() }}>
          Show all open findings
        </Link>
      </Notice>
    );
  }

  const finished = list.filter((x) => !isActive(x.status));
  const options = scan && !finished.some((x) => x.id === scan.id) ? [scan, ...finished] : finished;
  const change = (next: Partial<Filters>) =>
    setParams(filterParams({ ...filters, page: 0, ...next }), {
      // As in the project's list (FindingsPage).
      replace: next.q !== undefined,
      flushSync: true,
    });
  const data = findings.data;
  const base = project && `/projects/${project.name}`;
  const unfinished = scan !== null && isActive(scan.status);
  return (
    <>
      {data && !unfinished && <SeveritySummary counts={data.severities} />}
      <FilterBar
        filters={filters}
        projects={projects.data}
        scans={options}
        cwes={data?.cwes ?? []}
        onChange={change}
      />
      {scan && base && unfinished ? (
        <ActiveNotice scan={scan} base={base} first />
      ) : (
        <>
          {scan && base && <OutcomeNotice scan={scan} base={base} />}
          {findings.isError && !data && <LoadError />}
          {data && data.total > 0 && (
            <VulnerabilityTable
              rows={data.vulnerabilities.map((v) => ({ vulnerability: v, project: v.project }))}
              total={data.total}
              projects={data.projects}
              versions={data.cvss_versions}
              filters={filters}
              scan={scan}
              loading={findings.isPlaceholderData}
              onChange={change}
            />
          )}
          {data?.total === 0 &&
            !findings.isPlaceholderData &&
            (scan && base && !isFiltered({ ...filters, project: null }) ? (
              <NoFindings scan={scan} base={base} />
            ) : isFiltered(filters) ? (
              <NoMatch onClear={() => setParams({})} />
            ) : (
              <NothingOpen />
            ))}
        </>
      )}
    </>
  );
}

function LoadError() {
  return (
    <Notice tone="error" icon="alert">
      The findings could not be loaded. Reload the page to try again.
    </Notice>
  );
}

/** Nothing found yet, or nothing left to solve (not drawn). */
function NothingOpen() {
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="check" size={20} />
      </span>
      <span className={p.emptyTitle}>No open findings</span>
      <span className={p.emptyText}>What scans find in your projects appears here.</span>
    </div>
  );
}

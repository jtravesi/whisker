import { Link, useNavigate, useSearchParams } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Notice } from "../components/ui.tsx";
import { useVulnerabilities, type VulnerabilityList } from "../features/findings/api.ts";
import { FilterBar } from "../features/findings/FilterBar.tsx";
import {
  filterParams,
  isFiltered,
  parseFilters,
  type Filters,
} from "../features/findings/filters.ts";
import s from "../features/findings/findings.module.css";
import { ActiveNotice, NoFindings, NoMatch, OutcomeNotice } from "../features/findings/notices.tsx";
import { SeveritySummary } from "../features/findings/parts.tsx";
import { scanProgress, VulnerabilityTable } from "../features/findings/VulnerabilityTable.tsx";
import { canAnalyse, isArchived, type Project } from "../features/projects/format.ts";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";
import p from "../features/projects/projects.module.css";
import { useScan, useScans } from "../features/scans/api.ts";
import { isActive, type Scan } from "../features/scans/format.ts";

/**
 * Findings tab, the project's landing tab (design: Findings): the project's
 * open vulnerabilities, or all those one scan found when ?scan= names it,
 * most severe first, with search and filters (docs/specs.md, F-011).
 */
export function FindingsPage() {
  const { project, me } = useProjectContext();
  const [params, setParams] = useSearchParams();
  // The Scan filter offers the newest page of scans (50).
  const scans = useScans(project.id);
  const filters = parseFilters(params);
  const requested = filters.scan;
  const list = scans.data?.scans ?? [];
  const listed = requested ? list.find((x) => x.id === requested) : undefined;
  // A scan older than the newest page, from a link.
  const older = useScan(
    project.id,
    requested ?? "",
    Boolean(requested) && scans.isSuccess && !listed,
  );
  const known = listed ?? older.data ?? null;
  const findings = useVulnerabilities(
    project.id,
    filters,
    scanProgress(list),
    // Nothing to list before a scan finishes, nor for one that is missing.
    requested ? known !== null && !isActive(known.status) : list.some((x) => !isActive(x.status)),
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
  // What is open now comes from the newest of each mode: a scan of a target
  // says nothing about the code, nor the other way round.
  const newest = finished.filter((x, i) => finished.findIndex((y) => y.mode === x.mode) === i);
  // Null: any scan, that is, what is open now.
  const selected = known;
  // Active scans are listed newest first.
  const newestActive = list.find((x) => isActive(x.status)) ?? null;

  if (!selected && !latest) {
    // Only queued or running scans so far (described, not drawn).
    return newestActive && <ActiveNotice scan={newestActive} base={base} first />;
  }

  const options =
    !selected || finished.some((x) => x.id === selected.id) ? finished : [selected, ...finished];
  // An older scan can finish last: what is open now depends on it too.
  const pending =
    newestActive && (!selected || newestActive.number > selected.number) ? newestActive : null;

  const change = (next: Partial<Filters>) =>
    setParams(filterParams({ ...filters, page: 0, ...next }), {
      // Typing a search does not fill the browser's history.
      replace: next.q !== undefined,
      // At once: the controls show the URL's values, and would go back to the
      // old one for a moment after each click.
      flushSync: true,
    });

  return (
    <>
      {findings.data && !(selected && isActive(selected.status)) && (
        <SeveritySummary counts={findings.data.severities} />
      )}
      <FilterBar
        filters={filters}
        scans={options}
        cwes={findings.data?.cwes ?? []}
        foundAs={findings.data?.found_as ?? []}
        onChange={change}
      />
      {selected && (
        <Link to={`${base}/scans/${selected.id}`} className={s.link}>
          Scan details
        </Link>
      )}
      {selected && isActive(selected.status) ? (
        <ActiveNotice scan={selected} base={base} first />
      ) : (
        <>
          {pending && <ActiveNotice scan={pending} base={base} showing={selected} />}
          {selected ? (
            <OutcomeNotice scan={selected} base={base} />
          ) : (
            newest.map((x) => (
              <OutcomeNotice
                key={x.id}
                scan={x}
                base={base}
                earlier={finished.some((y) => precedes(y, x))}
              />
            ))
          )}
          {findings.isError && !findings.data ? (
            <Notice tone="error" icon="alert">
              The findings could not be loaded. Reload the page to try again.
            </Notice>
          ) : (
            findings.data && (
              <ProjectVulnerabilities
                project={project}
                filters={filters}
                scan={selected}
                newest={newest}
                data={findings.data}
                loading={findings.isPlaceholderData}
                onChange={change}
                onClear={() => setParams({})}
              />
            )
          )}
        </>
      )}
    </>
  );
}

/** Whether a scan is an earlier one of the same: the code, or a target as the same user. */
function precedes(a: Scan, b: Scan): boolean {
  return (
    a.number < b.number &&
    a.mode === b.mode &&
    a.target?.id === b.target?.id &&
    a.test_user?.id === b.test_user?.id
  );
}

/** The project's page of vulnerabilities. newest is the newest finished scan of each mode. */
function ProjectVulnerabilities({
  project,
  filters,
  scan,
  newest,
  data,
  loading,
  onChange,
  onClear,
}: {
  project: Project;
  filters: Filters;
  scan: Scan | null;
  newest: Scan[];
  data: VulnerabilityList;
  /** data is still that of the previous filters or page. */
  loading: boolean;
  onChange: (change: Partial<Filters>) => void;
  onClear: () => void;
}) {
  const empty = scan ?? newest[0];
  if (data.total === 0 && empty) {
    if (loading) return null;
    if (isFiltered(filters)) return <NoMatch onClear={onClear} />;
    // The newest finished scans did find some: a later job has fixed them.
    if (!scan && newest.some((x) => x.jobs.some((j) => (j.findings ?? 0) > 0)))
      return <NothingOpen />;
    return <NoFindings scan={empty} base={`/projects/${project.name}`} />;
  }
  return (
    <VulnerabilityTable
      rows={data.vulnerabilities.map((vulnerability) => ({ vulnerability, project }))}
      total={data.total}
      versions={[project.cvss_version]}
      filters={filters}
      scan={scan}
      loading={loading}
      foundAs={data.found_as.length > 0}
      onChange={onChange}
    />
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

/** Nothing found so far is still to be solved (not drawn). */
function NothingOpen() {
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="check" size={20} />
      </span>
      <span className={p.emptyTitle}>No open findings</span>
      <span className={p.emptyText}>Everything found in this project is fixed or dismissed.</span>
    </div>
  );
}

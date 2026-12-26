import type { ReactNode } from "react";
import { Link, useNavigate } from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Button, Notice } from "../../components/ui.tsx";
import { filterParams, NO_FILTERS, type Filters } from "../findings/filters.ts";
import { STATUS_LABELS, type VulnerabilityStatus } from "../findings/format.ts";
import { SeveritySummary } from "../findings/parts.tsx";
import { useProjects, type Watch } from "../projects/api.ts";
import type { Project } from "../projects/format.ts";
import { ProjectTable } from "../projects/ProjectTable.tsx";
import p from "../projects/projects.module.css";
import { formatCount, MODE_LABELS, TOOLS } from "../scans/format.ts";
import { ScanTable, type ListedScan } from "../scans/ScanTable.tsx";
import { recentProjects, useDashboard, useRecentScans, watchScans, type Dashboard } from "./api.ts";
import { BarChart } from "./BarChart.tsx";
import s from "./dashboard.module.css";

/**
 * What the Dashboard and a project's Overview show (design: Dashboard;
 * docs/specs.md, F-011): of one project or, with null, of every project the
 * caller can see.
 */
export function DashboardView({ project }: { project: Project | null }) {
  const scans = useRecentScans(project);
  // Their progress is part of the query: wait, so as not to count twice.
  const settled = scans.data !== undefined || scans.isError;
  const watch = watchScans(scans.data ?? []);
  const counts = useDashboard(project?.id ?? null, watch, settled);
  const base = project ? `/projects/${project.name}` : "";

  if (counts.isPending) return null;
  const data = counts.data;
  const recent = (
    <RecentScans rows={scans.data} showProject={!project} allScans={`${base}/scans`} />
  );
  if (data && !data.has_finished_scan) {
    return (
      <>
        <NothingYet />
        {scans.data?.length !== 0 && recent}
      </>
    );
  }
  return (
    <>
      {data ? (
        <Counts data={data} global={!project} findings={`${base}/findings`} />
      ) : (
        <Notice tone="error" icon="alert">
          The figures could not be loaded. Reload the page to try again.
        </Notice>
      )}
      {recent}
      {!project && <RecentProjects watch={watch} />}
    </>
  );
}

const STATUS_FILL: Record<VulnerabilityStatus, string | undefined> = {
  open: s.fillOpen,
  confirmed: s.fillConfirmed,
  "accepted-risk": s.fillAcceptedRisk,
  "false-positive": s.fillFalsePositive,
  fixed: s.fillFixed,
};

/** Each count links to the list of what it counts. */
function Counts({
  data,
  global,
  findings,
}: {
  data: Dashboard;
  global: boolean;
  findings: string;
}) {
  // Without a status, the lists show the open and confirmed ones too.
  const link = (filter: Partial<Filters>) =>
    `${findings}?${new URLSearchParams(filterParams({ ...NO_FILTERS, ...filter })).toString()}`;
  const count = new Map(data.statuses.map((x) => [x.status, x.count]));
  const open = Object.values(data.severities).reduce((sum, n) => sum + n, 0);
  const byMode = data.modes.reduce((sum, x) => sum + x.count, 0);
  const projects = `${formatCount(data.projects)} ${data.projects === 1 ? "project" : "projects"}`;
  return (
    <>
      <div className={s.severities}>
        <span className={s.caption}>
          Open vulnerabilities by severity{global && ` · ${projects}`}
        </span>
        <SeveritySummary
          label="Open vulnerabilities by severity"
          counts={data.severities}
          to={(severity) => link({ severity: [severity] })}
        />
      </div>
      <div className={s.grid}>
        <Panel title="Open vulnerabilities by OWASP Top 10:2025">
          {data.owasp.length ? (
            <BarChart
              labels="wide"
              bars={data.owasp.map((x) => ({
                key: x.code,
                label: `${x.code} ${x.name}`,
                count: x.count,
                to: link({ owasp: [x.code] }),
              }))}
            />
          ) : (
            <p className={s.nothing}>
              {open > 0 ? "None of the open ones has a category" : "Nothing open"}
            </p>
          )}
        </Panel>
        <Panel title="By triage status · all vulnerabilities">
          <BarChart
            // In the order of the design.
            bars={(Object.keys(STATUS_FILL) as VulnerabilityStatus[]).map((status) => ({
              key: status,
              label: STATUS_LABELS[status],
              count: count.get(status) ?? 0,
              to: link({ status: [status] }),
              fill: STATUS_FILL[status],
            }))}
          />
        </Panel>
        <Panel title="Open by tool">
          {data.tools.length ? (
            <BarChart
              labels="medium"
              bars={data.tools.map((x) => ({
                key: x.tool,
                label: TOOLS[x.tool].label,
                count: x.count,
                to: link({ tool: [x.tool] }),
              }))}
            />
          ) : (
            <p className={s.nothing}>Nothing open</p>
          )}
        </Panel>
        <Panel title="Open by scan mode">
          {data.modes.length ? (
            <BarChart
              bars={data.modes.map((x) => ({
                key: x.mode,
                label: MODE_LABELS[x.mode],
                count: x.count,
                to: link({ mode: [x.mode] }),
              }))}
            />
          ) : (
            <p className={s.nothing}>Nothing open</p>
          )}
          {byMode > open && (
            <Notice tone="info" icon="info">
              A vulnerability found in several modes counts in each. The bars do not add up to the{" "}
              {formatCount(open)} open {open === 1 ? "vulnerability" : "vulnerabilities"}.
            </Notice>
          )}
        </Panel>
      </div>
    </>
  );
}

function Panel({
  title,
  link,
  children,
}: {
  title: string;
  link?: { to: string; text: string };
  children: ReactNode;
}) {
  return (
    <section className={s.panel} aria-label={title}>
      <div className={s.panelHead}>
        <h2 className={s.panelTitle}>{title}</h2>
        {link && (
          <Link to={link.to} className={s.panelLink}>
            {link.text}
          </Link>
        )}
      </div>
      {children}
    </section>
  );
}

function RecentScans({
  rows,
  showProject,
  allScans,
}: {
  /** Undefined: they could not be loaded. */
  rows: ListedScan[] | undefined;
  showProject: boolean;
  allScans: string;
}) {
  return (
    <Panel title="Recent scans" link={{ to: allScans, text: "All scans" }}>
      {rows ? (
        <ScanTable rows={rows} showProject={showProject} inPanel />
      ) : (
        <Notice tone="error" icon="alert">
          The scans could not be loaded. Reload the page to try again.
        </Notice>
      )}
    </Panel>
  );
}

function RecentProjects({ watch }: { watch: Watch }) {
  const projects = useProjects("active", watch);
  if (projects.isPending) return null;
  return (
    <Panel title="Projects" link={{ to: "/projects", text: "All projects" }}>
      {projects.data ? (
        <ProjectTable projects={recentProjects(projects.data)} />
      ) : (
        <Notice tone="error" icon="alert">
          The projects could not be loaded. Reload the page to try again.
        </Notice>
      )}
    </Panel>
  );
}

/** Design: Dashboard, Empty · no scans yet. */
function NothingYet() {
  const navigate = useNavigate();
  return (
    <div className={p.empty}>
      <span className={p.emptyIcon}>
        <Icon name="play" size={20} />
      </span>
      <span className={p.emptyTitle}>Nothing to show yet</span>
      <span className={p.emptyText}>Charts appear after the first scan finishes.</span>
      <Button variant="secondary" onClick={() => void navigate("/projects")}>
        Go to projects
      </Button>
    </div>
  );
}

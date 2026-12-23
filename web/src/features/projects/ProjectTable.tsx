import { Link } from "react-router";

import { Chip } from "../../components/ui.tsx";
import f from "../findings/findings.module.css";
import { SeverityCounts } from "../findings/parts.tsx";
import { MODE_LABELS } from "../scans/format.ts";
import a from "../users/admin.module.css";
import { formatDate, isArchived, type Project } from "./format.ts";
import { RoleChip } from "./parts.tsx";
import p from "./projects.module.css";

/** The projects list (designs: ProjectsStates, Dashboard). */
export function ProjectTable({
  projects,
  noMatch = false,
}: {
  projects: Project[];
  /** Says that no project matches the search. */
  noMatch?: boolean;
}) {
  return (
    <div className={a.tableWrap}>
      <table className={a.table} style={{ minWidth: 900 }}>
        <thead>
          <tr>
            <th scope="col" style={{ width: "32%" }}>
              Project
            </th>
            <th scope="col" style={{ width: "17%" }}>
              Last scan
            </th>
            <th scope="col" style={{ width: "25%" }}>
              Open findings
            </th>
            <th scope="col" style={{ width: "10%" }}>
              Members
            </th>
            <th scope="col" style={{ width: "16%" }}>
              Your role
            </th>
          </tr>
        </thead>
        <tbody>
          {projects.map((pr) => (
            <ProjectRow key={pr.id} project={pr} />
          ))}
          {noMatch && (
            <tr>
              <td colSpan={5} className={a.empty}>
                No projects match this search.
              </td>
            </tr>
          )}
        </tbody>
      </table>
    </div>
  );
}

function ProjectRow({ project: pr }: { project: Project }) {
  return (
    <tr>
      <th scope="row" className={p.rowHead}>
        <span className={p.projectCell}>
          <span className={p.projectTitle}>
            <Link to={`/projects/${pr.name}`} className={p.projectLink}>
              {pr.name}
            </Link>
            {isArchived(pr) && <Chip tone="neutral">Archived</Chip>}
          </span>
          {pr.description && <span className={p.sub}>{pr.description}</span>}
        </span>
      </th>
      <td>
        {pr.last_scan ? (
          <span className={f.lastScan}>
            <span>{formatDate(pr.last_scan.created_at)}</span>
            <span className={p.sub}>{MODE_LABELS[pr.last_scan.mode]}</span>
          </span>
        ) : (
          <span className={p.muted}>No scans yet</span>
        )}
      </td>
      <td>
        {/* The newest finished scan's findings (F-002). */}
        {pr.open_findings ? (
          <SeverityCounts counts={pr.open_findings} />
        ) : (
          <span className={p.muted}>No findings</span>
        )}
      </td>
      <td>{pr.member_count}</td>
      <td>
        <RoleChip role={pr.my_role} />
        {pr.my_role === "admin" && <span className={p.notMember}>Not a member</span>}
      </td>
    </tr>
  );
}

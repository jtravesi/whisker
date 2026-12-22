import { useMemo, useState } from "react";
import { Link } from "react-router";

import { Icon } from "../components/icons.tsx";
import { Button, Chip, Notice, SrOnly } from "../components/ui.tsx";
import { useProjects, type Status } from "../features/projects/api.ts";
import f from "../features/findings/findings.module.css";
import { SeverityCounts } from "../features/findings/parts.tsx";
import { formatDate, isArchived, type Project } from "../features/projects/format.ts";
import { NewProjectForm } from "../features/projects/NewProjectForm.tsx";
import { RoleChip, Select } from "../features/projects/parts.tsx";
import p from "../features/projects/projects.module.css";
import { MODE_LABELS } from "../features/scans/format.ts";
import a from "../features/users/admin.module.css";
import type { CurrentUser } from "../session/session.ts";

const STATUS_WORD: Record<Status, string> = { active: "active ", archived: "archived ", all: "" };

/** Projects list and New project (design: ProjectsStates). */
export function ProjectsPage({ me }: { me: CurrentUser }) {
  const [status, setStatus] = useState<Status>("active");
  const [search, setSearch] = useState("");
  const [creating, setCreating] = useState(false);
  const projects = useProjects(status);

  // Client-side search by name or description (F-002).
  const visible = useMemo(() => {
    const q = search.trim().toLowerCase();
    return (projects.data ?? []).filter(
      (pr) => !q || pr.name.includes(q) || pr.description.toLowerCase().includes(q),
    );
  }, [projects.data, search]);

  const loaded = projects.isSuccess;
  const none = loaded && (projects.data ?? []).length === 0;
  const count = visible.length;

  return (
    <>
      <div className={a.head}>
        <div className={a.titles}>
          {me.global_role === "admin" && <div className={a.eyebrow}>Admins see every project</div>}
          <h1 className={a.title}>Projects</h1>
        </div>
        <Button icon="plus" onClick={() => setCreating(true)}>
          New project
        </Button>
      </div>
      <div className={a.filters}>
        <label className={a.search}>
          <Icon name="search" />
          <SrOnly>Search projects</SrOnly>
          <input
            type="search"
            placeholder="Search projects…"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </label>
        <Select
          label="Status"
          fieldClassName={p.statusFilter}
          small
          width={150}
          value={status}
          onChange={(e) => setStatus(e.target.value as Status)}
        >
          <option value="active">Active</option>
          <option value="archived">Archived</option>
          <option value="all">All</option>
        </Select>
      </div>
      {projects.isError && (
        <Notice tone="error" icon="alert">
          The projects could not be loaded. Reload the page to try again.
        </Notice>
      )}
      {none && status === "archived" && (
        <div className={p.empty}>
          <span className={p.emptyIcon}>
            <Icon name="info" size={20} />
          </span>
          <span className={p.emptyTitle}>No archived projects.</span>
          <span className={p.emptyText}>
            Archived projects appear here. They are read-only and can be restored.
          </span>
        </div>
      )}
      {none && status !== "archived" && (
        <div className={p.empty}>
          <span className={p.emptyIcon}>
            <Icon name="plus" size={20} />
          </span>
          <span className={p.emptyTitle}>No projects yet</span>
          <span className={p.emptyText}>
            Create a project to upload code and run your first scan. You will be its Manager.
          </span>
          {!creating && (
            <Button icon="plus" onClick={() => setCreating(true)}>
              New project
            </Button>
          )}
        </div>
      )}
      {!none && (
        <>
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
                {visible.map((pr) => (
                  <ProjectRow key={pr.id} project={pr} />
                ))}
                {loaded && count === 0 && (
                  <tr>
                    <td colSpan={5} className={a.empty}>
                      No projects match this search.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
          {loaded && (
            <p className={a.footer}>
              {count} {STATUS_WORD[status]}
              {count === 1 ? "project" : "projects"}
            </p>
          )}
        </>
      )}
      {creating && <NewProjectForm me={me} onCancel={() => setCreating(false)} />}
    </>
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

import { useMemo, useState } from "react";

import { Icon } from "../components/icons.tsx";
import { Button, Notice, SrOnly } from "../components/ui.tsx";
import { useProjects, type Status } from "../features/projects/api.ts";
import { NewProjectForm } from "../features/projects/NewProjectForm.tsx";
import { Select } from "../features/projects/parts.tsx";
import { ProjectTable } from "../features/projects/ProjectTable.tsx";
import p from "../features/projects/projects.module.css";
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
          <ProjectTable projects={visible} noMatch={loaded && count === 0} />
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

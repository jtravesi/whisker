import { useState } from "react";
import { Link, NavLink, Outlet, useLocation, useOutletContext, useParams } from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Button, Chip, Notice } from "../../components/ui.tsx";
import type { CurrentUser } from "../../session/session.ts";
import a from "../users/admin.module.css";
import { useProjectByName } from "./api.ts";
import { canManage, isArchived, type Project } from "./format.ts";
import { ProjectDialogs, type ProjectDialogState } from "./ProjectDialogs.tsx";
import { RoleChip } from "./parts.tsx";
import s from "./projects.module.css";

export interface ProjectContext {
  project: Project;
  me: CurrentUser;
}

/** The project and signed-in user, for the tabs under ProjectLayout. */
export function useProjectContext(): ProjectContext {
  return useOutletContext<ProjectContext>();
}

/**
 * Project page (design: ProjectPage): breadcrumb, header with the caller's
 * role, the section tabs, and the archived notice on every tab. Findings and
 * Scans tabs arrive with those features; Members is the landing tab until
 * then.
 */
export function ProjectLayout({ me }: { me: CurrentUser }) {
  const { name = "" } = useParams();
  const { pathname } = useLocation();
  const project = useProjectByName(name);
  const [dialog, setDialog] = useState<ProjectDialogState>(null);
  const tab = pathname.endsWith("/settings") ? "Settings" : "Members";

  if (project.isPending) return null;
  const p = project.data;
  if (!p) {
    return (
      <>
        <nav aria-label="Breadcrumb" className={s.breadcrumb}>
          <Link to="/projects">Projects</Link>
        </nav>
        <Notice tone="error" icon="alert">
          {project.isError
            ? "The project could not be loaded. Reload the page to try again."
            : "This project does not exist, or you do not have access to it."}
        </Notice>
      </>
    );
  }

  const base = `/projects/${p.name}`;
  const tabClass = a.tab ?? "";
  return (
    <>
      <div className={s.head}>
        <div className={s.titles}>
          <nav aria-label="Breadcrumb" className={s.breadcrumb}>
            <Link to="/projects">Projects</Link> /{" "}
            <Link to={base} className={s.mono}>
              {p.name}
            </Link>{" "}
            / {tab}
          </nav>
          <div className={s.titleRow}>
            <h1 className={s.title}>{p.name}</h1>
            {isArchived(p) && <Chip tone="neutral">Archived</Chip>}
            <span className={s.roleLabel}>Your role</span>
            <RoleChip role={p.my_role} />
          </div>
        </div>
      </div>
      <nav className={a.tabs} aria-label="Project sections">
        <NavLink to={`${base}/members`} className={tabClass}>
          Members
        </NavLink>
        <NavLink to={`${base}/settings`} className={tabClass}>
          Settings
        </NavLink>
      </nav>
      {isArchived(p) && (
        <div role="status" className={s.archivedBar}>
          <span className={s.archivedText}>
            <Icon name="lock" size={18} />
            This project is archived and read-only.
          </span>
          {canManage(p, me) && (
            <Button
              variant="secondary"
              icon="refresh"
              className={s.barButton}
              onClick={() => setDialog({ kind: "restore" })}
            >
              Restore
            </Button>
          )}
        </div>
      )}
      <Outlet context={{ project: p, me } satisfies ProjectContext} />
      <ProjectDialogs project={p} state={dialog} onChange={setDialog} />
    </>
  );
}

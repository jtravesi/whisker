import { useState } from "react";
import {
  Link,
  NavLink,
  Outlet,
  useMatch,
  useNavigate,
  useOutletContext,
  useParams,
} from "react-router";

import { Icon } from "../../components/icons.tsx";
import { Button, Chip, Notice } from "../../components/ui.tsx";
import type { CurrentUser } from "../../session/session.ts";
import a from "../users/admin.module.css";
import { useVulnerability } from "../findings/api.ts";
import { useScan } from "../scans/api.ts";
import { useTarget } from "../targets/api.ts";
import { useTestUsers } from "../testusers/api.ts";
import { useProjectByName } from "./api.ts";
import { canAnalyse, canManage, isArchived, type Project } from "./format.ts";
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

type Page =
  | { kind: "tab"; tab: "Overview" | "Findings" | "Scans" | "Targets" | "Members" | "Settings" }
  | { kind: "newTarget" }
  | { kind: "target" | "editTarget" | "newTestUser"; targetId: string }
  | { kind: "editTestUser"; targetId: string; testUserId: string }
  | { kind: "newScan" }
  | { kind: "scan"; scanId: string }
  | { kind: "finding"; findingId: string };

/** Which project page the URL shows (routes.tsx). */
function usePage(): Page {
  const finding = useMatch("/projects/:name/findings/:findingId");
  const scan = useMatch("/projects/:name/scans/:scanId");
  const overview = useMatch("/projects/:name/overview");
  const scans = useMatch("/projects/:name/scans");
  const targets = useMatch("/projects/:name/targets");
  const target = useMatch("/projects/:name/targets/:targetId");
  const editTarget = useMatch("/projects/:name/targets/:targetId/edit");
  const newTestUser = useMatch("/projects/:name/targets/:targetId/test-users/new");
  const testUser = useMatch("/projects/:name/targets/:targetId/test-users/:testUserId/edit");
  const members = useMatch("/projects/:name/members");
  const settings = useMatch("/projects/:name/settings");
  const scanId = scan?.params.scanId;
  const findingId = finding?.params.findingId;
  if (findingId) return { kind: "finding", findingId };
  if (scanId === "new") return { kind: "newScan" };
  if (scanId) return { kind: "scan", scanId };
  if (overview) return { kind: "tab", tab: "Overview" };
  if (scans) return { kind: "tab", tab: "Scans" };
  if (targets) return { kind: "tab", tab: "Targets" };
  if (target?.params.targetId === "new") return { kind: "newTarget" };
  if (target?.params.targetId) return { kind: "target", targetId: target.params.targetId };
  if (editTarget?.params.targetId)
    return { kind: "editTarget", targetId: editTarget.params.targetId };
  if (newTestUser?.params.targetId)
    return { kind: "newTestUser", targetId: newTestUser.params.targetId };
  if (testUser?.params.targetId && testUser.params.testUserId)
    return {
      kind: "editTestUser",
      targetId: testUser.params.targetId,
      testUserId: testUser.params.testUserId,
    };
  if (members) return { kind: "tab", tab: "Members" };
  if (settings) return { kind: "tab", tab: "Settings" };
  return { kind: "tab", tab: "Findings" };
}

/**
 * Project page (designs: ProjectPage, Dashboard, Findings, FindingDetail, Scans,
 * ScanNew, ScanDetail, Targets, TargetForm, TestUserForm): breadcrumb, header with the
 * caller's role and New scan (Add target on the Targets tab), the section
 * tabs, and the archived notice on every page. New scan, a scan's detail and
 * a finding's detail have no tabs. Findings is the landing tab.
 */
export function ProjectLayout({ me }: { me: CurrentUser }) {
  const { name = "" } = useParams();
  const page = usePage();
  const project = useProjectByName(name);
  const navigate = useNavigate();
  const [dialog, setDialog] = useState<ProjectDialogState>(null);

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
  const targetPage = page.kind === "newTarget" || "targetId" in page;
  const targetsTab = page.kind === "tab" && page.tab === "Targets";
  const newScan = page.kind === "tab" && !targetsTab && canAnalyse(p, me) && !isArchived(p);
  const addTarget = targetsTab && canManage(p, me) && !isArchived(p);
  return (
    <>
      <div className={s.head}>
        <div className={s.titles}>
          <nav aria-label="Breadcrumb" className={s.breadcrumb}>
            <Link to="/projects">Projects</Link> /{" "}
            <Link to={base} className={s.mono}>
              {p.name}
            </Link>{" "}
            / <Crumb page={page} base={base} projectId={p.id} />
          </nav>
          <div className={s.titleRow}>
            <h1 className={s.title}>{p.name}</h1>
            {isArchived(p) && <Chip tone="neutral">Archived</Chip>}
            <span className={s.roleLabel}>Your role</span>
            <RoleChip role={p.my_role} />
          </div>
        </div>
        {newScan && (
          <Button icon="plus" onClick={() => void navigate(`${base}/scans/new`)}>
            New scan
          </Button>
        )}
        {addTarget && (
          <Button icon="plus" onClick={() => void navigate(`${base}/targets/new`)}>
            Add target
          </Button>
        )}
      </div>
      {(page.kind === "tab" || targetPage) && (
        <nav className={a.tabs} aria-label="Project sections">
          <NavLink to={`${base}/overview`} className={tabClass}>
            Overview
          </NavLink>
          <NavLink to={`${base}/findings`} end className={tabClass}>
            Findings
          </NavLink>
          <NavLink to={`${base}/scans`} end className={tabClass}>
            Scans
          </NavLink>
          <NavLink to={`${base}/targets`} className={tabClass}>
            Targets
          </NavLink>
          <NavLink to={`${base}/members`} className={tabClass}>
            Members
          </NavLink>
          <NavLink to={`${base}/settings`} className={tabClass}>
            Settings
          </NavLink>
        </nav>
      )}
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

/** The last breadcrumb parts: "Scans", "Scans / #13", "Findings / <title>"… */
function Crumb({ page, base, projectId }: { page: Page; base: string; projectId: string }) {
  switch (page.kind) {
    case "tab":
      return <>{page.tab}</>;
    case "newScan":
      return <>New scan</>;
    case "scan":
      return (
        <>
          <Link to={`${base}/scans`}>Scans</Link> /{" "}
          <ScanNumber projectId={projectId} id={page.scanId} />
        </>
      );
    case "newTarget":
      return (
        <>
          <Link to={`${base}/targets`}>Targets</Link> / New target
        </>
      );
    case "target":
      return (
        <>
          <Link to={`${base}/targets`}>Targets</Link> /{" "}
          <TargetName projectId={projectId} id={page.targetId} />
        </>
      );
    case "editTarget":
      return (
        <>
          <Link to={`${base}/targets`}>Targets</Link> /{" "}
          <Link to={`${base}/targets/${page.targetId}`}>
            <TargetName projectId={projectId} id={page.targetId} />
          </Link>{" "}
          / Edit
        </>
      );
    case "newTestUser":
    case "editTestUser":
      return (
        <>
          <Link to={`${base}/targets`}>Targets</Link> /{" "}
          <Link to={`${base}/targets/${page.targetId}`}>
            <TargetName projectId={projectId} id={page.targetId} />
          </Link>{" "}
          /{" "}
          {"testUserId" in page ? <EditedUser projectId={projectId} {...page} /> : "New test user"}
        </>
      );
    case "finding":
      return (
        <>
          <Link to={`${base}/findings`}>Findings</Link> /{" "}
          <FindingTitle projectId={projectId} id={page.findingId} />
        </>
      );
  }
}

/** Shares the detail page's query, so it adds no request. */
function FindingTitle({ projectId, id }: { projectId: string; id: string }) {
  const finding = useVulnerability(projectId, id);
  return <>{finding.data?.title ?? ""}</>;
}

/** Shares the target page's query, so it adds no request. */
function TargetName({ projectId, id }: { projectId: string; id: string }) {
  const target = useTarget(projectId, id);
  return <>{target.data?.name ?? ""}</>;
}

/** Shares the detail page's query, so it adds no request. */
function ScanNumber({ projectId, id }: { projectId: string; id: string }) {
  const scan = useScan(projectId, id);
  return <>{scan.data ? `#${scan.data.number}` : ""}</>;
}

/** "Customer / Edit". Shares the query of the panel in the target's page. */
function EditedUser({
  projectId,
  targetId,
  testUserId,
}: {
  projectId: string;
  targetId: string;
  testUserId: string;
}) {
  const users = useTestUsers(projectId, targetId);
  return <>{users.data?.find((u) => u.id === testUserId)?.name ?? ""} / Edit</>;
}

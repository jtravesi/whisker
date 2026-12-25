import type { ReactNode } from "react";
import { createBrowserRouter, Navigate, type RouteObject } from "react-router";

import { ProjectLayout } from "./features/projects/ProjectLayout.tsx";
import { AppShell } from "./layout/AppShell.tsx";
import { AccountPage } from "./pages/AccountPage.tsx";
import { AllFindingsPage } from "./pages/AllFindingsPage.tsx";
import { AllScansPage } from "./pages/AllScansPage.tsx";
import { AuditLogPage } from "./pages/AuditLogPage.tsx";
import { DashboardPage } from "./pages/DashboardPage.tsx";
import { FindingDetailPage } from "./pages/FindingDetailPage.tsx";
import { FindingsPage } from "./pages/FindingsPage.tsx";
import { LoginPage } from "./pages/LoginPage.tsx";
import { OverviewPage } from "./pages/OverviewPage.tsx";
import { ProjectMembersPage } from "./pages/ProjectMembersPage.tsx";
import { ProjectSettingsPage } from "./pages/ProjectSettingsPage.tsx";
import { ProjectsPage } from "./pages/ProjectsPage.tsx";
import { ScanDetailPage } from "./pages/ScanDetailPage.tsx";
import { ScanNewPage } from "./pages/ScanNewPage.tsx";
import { ScansPage } from "./pages/ScansPage.tsx";
import { PrivateAddressesPage } from "./pages/PrivateAddressesPage.tsx";
import { SetupMfaPage, SetupPasswordPage } from "./pages/SetupPages.tsx";
import { EditTargetPage, NewTargetPage } from "./pages/TargetFormPage.tsx";
import { TargetPage } from "./pages/TargetPage.tsx";
import { EditTestUserPage, NewTestUserPage } from "./pages/TestUserFormPage.tsx";
import { TargetsPage } from "./pages/TargetsPage.tsx";
import { UsersPage } from "./pages/UsersPage.tsx";
import { homeFor, useCurrentUser, type CurrentUser } from "./session/session.ts";

type Access = "password" | "mfa" | "full" | "admin";

/** Whether a user in this state may see a screen with this access level. */
function allowed(user: CurrentUser, access: Access): boolean {
  const restricted = user.restrictions.length > 0;
  switch (access) {
    case "password":
      return homeFor(user) === "/setup/password";
    case "mfa":
      return homeFor(user) === "/setup/mfa";
    case "full":
      return !restricted;
    case "admin":
      return !restricted && user.global_role === "admin";
  }
}

/**
 * Renders a screen only in the session state it belongs to; any other
 * state is sent to its own home (see homeFor). A restricted session can
 * therefore never reach the shell, and only admins reach the admin screens,
 * whatever URL is typed. The API enforces the same rules.
 */
function Guard({ access, render }: { access: Access; render: (user: CurrentUser) => ReactNode }) {
  const me = useCurrentUser();
  if (me.isPending) return null;
  const user = me.data ?? null;
  // After an expiry, homeFor(null) is /login?expired=1 (notice shown).
  if (!user || !allowed(user, access)) return <Navigate to={homeFor(user)} replace />;
  return render(user);
}

export const routes: RouteObject[] = [
  { path: "/login", element: <LoginPage /> },
  {
    path: "/setup/password",
    element: <Guard access="password" render={(u) => <SetupPasswordPage user={u} />} />,
  },
  { path: "/setup/mfa", element: <Guard access="mfa" render={(u) => <SetupMfaPage user={u} />} /> },
  {
    element: <Guard access="full" render={(u) => <AppShell user={u} />} />,
    children: [
      {
        path: "/dashboard",
        element: <Guard access="full" render={(u) => <DashboardPage me={u} />} />,
      },
      {
        path: "/projects",
        element: <Guard access="full" render={(u) => <ProjectsPage me={u} />} />,
      },
      {
        // One URL per tab (design: ProjectPage). Findings is the landing tab.
        // The API decides what each role may see.
        path: "/projects/:name",
        element: <Guard access="full" render={(u) => <ProjectLayout me={u} />} />,
        children: [
          { index: true, element: <Navigate to="findings" replace /> },
          { path: "overview", element: <OverviewPage /> },
          // ?scan=<id> picks the scan; the newest finished one by default.
          { path: "findings", element: <FindingsPage /> },
          { path: "findings/:findingId", element: <FindingDetailPage /> },
          { path: "scans", element: <ScansPage /> },
          // The scan id, not its number, is in the URL: the API looks scans up by id.
          { path: "scans/new", element: <ScanNewPage /> },
          { path: "scans/:scanId", element: <ScanDetailPage /> },
          { path: "targets", element: <TargetsPage /> },
          { path: "targets/new", element: <NewTargetPage /> },
          { path: "targets/:targetId", element: <TargetPage /> },
          { path: "targets/:targetId/edit", element: <EditTargetPage /> },
          { path: "targets/:targetId/test-users/new", element: <NewTestUserPage /> },
          {
            path: "targets/:targetId/test-users/:testUserId/edit",
            element: <EditTestUserPage />,
          },
          { path: "members", element: <ProjectMembersPage /> },
          { path: "settings", element: <ProjectSettingsPage /> },
        ],
      },
      { path: "/scans", element: <Guard access="full" render={() => <AllScansPage />} /> },
      {
        path: "/findings",
        element: <Guard access="full" render={() => <AllFindingsPage />} />,
      },
      {
        path: "/account",
        element: <Guard access="full" render={(u) => <AccountPage user={u} />} />,
      },
      { path: "/users", element: <Guard access="admin" render={(u) => <UsersPage me={u} />} /> },
      { path: "/users/audit", element: <Guard access="admin" render={() => <AuditLogPage />} /> },
      {
        path: "/users/private-addresses",
        element: <Guard access="admin" render={() => <PrivateAddressesPage />} />,
      },
    ],
  },
  { path: "*", element: <Home /> },
];

function Home() {
  const me = useCurrentUser();
  if (me.isPending) return null;
  return <Navigate to={homeFor(me.data)} replace />;
}

export function createAppRouter() {
  return createBrowserRouter(routes);
}

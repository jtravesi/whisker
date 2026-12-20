import type { ReactNode } from "react";
import { createBrowserRouter, Navigate, type RouteObject } from "react-router";

import { AppShell } from "./layout/AppShell.tsx";
import { AccountPage } from "./pages/AccountPage.tsx";
import { LoginPage } from "./pages/LoginPage.tsx";
import { SetupMfaPage, SetupPasswordPage } from "./pages/SetupPages.tsx";
import { homeFor, useCurrentUser, type CurrentUser } from "./session/session.ts";

/**
 * Renders a screen only in the session state it belongs to; any other
 * state is sent to its own home (see homeFor). A restricted session can
 * therefore never reach the shell, whatever URL is typed.
 */
function Guard({ path, render }: { path: string; render: (user: CurrentUser) => ReactNode }) {
  const me = useCurrentUser();
  if (me.isPending) return null;
  const user = me.data ?? null;
  const home = homeFor(user);
  // After an expiry, homeFor(null) is /login?expired=1 (notice shown).
  if (!user || home !== path) return <Navigate to={home} replace />;
  return render(user);
}

export const routes: RouteObject[] = [
  { path: "/login", element: <LoginPage /> },
  {
    path: "/setup/password",
    element: <Guard path="/setup/password" render={(u) => <SetupPasswordPage user={u} />} />,
  },
  {
    path: "/setup/mfa",
    element: <Guard path="/setup/mfa" render={(u) => <SetupMfaPage user={u} />} />,
  },
  {
    element: <Guard path="/account" render={(u) => <AppShell user={u} />} />,
    children: [{ path: "/account", element: <AccountRoute /> }],
  },
  { path: "*", element: <Home /> },
];

function AccountRoute() {
  const me = useCurrentUser();
  return me.data ? <AccountPage user={me.data} /> : null;
}

function Home() {
  const me = useCurrentUser();
  if (me.isPending) return null;
  return <Navigate to={homeFor(me.data)} replace />;
}

export function createAppRouter() {
  return createBrowserRouter(routes);
}

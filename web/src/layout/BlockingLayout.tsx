import type { ReactNode } from "react";

import { Logo } from "../components/Logo.tsx";
import { Button } from "../components/ui.tsx";
import { useLogout } from "../session/session.ts";
import s from "./BlockingLayout.module.css";

/**
 * Screens that block the rest of the app until a step is done (designs:
 * MfaRequired, PasswordForced): only Log out is available.
 */
export function BlockingLayout({ username, children }: { username: string; children: ReactNode }) {
  const logout = useLogout();
  return (
    <div className={s.page}>
      <header className={s.header}>
        <Logo />
        <div className={s.who}>
          <span className={s.signedIn}>
            Signed in as <strong>{username}</strong>
          </span>
          <Button variant="secondary" compact icon="logout" onClick={() => void logout()}>
            Log out
          </Button>
        </div>
      </header>
      <main className={s.content}>{children}</main>
    </div>
  );
}

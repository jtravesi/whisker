import { useQueryClient } from "@tanstack/react-query";

import { cx, Notice, ui } from "../components/ui.tsx";
import { MfaEnrollment } from "../features/MfaEnrollment.tsx";
import { PasswordForm } from "../features/PasswordForm.tsx";
import { BlockingLayout } from "../layout/BlockingLayout.tsx";
import { ME_KEY, type CurrentUser } from "../session/session.ts";
import s from "./SetupPages.module.css";

/** Forced password change after an admin reset (design: PasswordForced). */
export function SetupPasswordPage({ user }: { user: CurrentUser }) {
  const qc = useQueryClient();
  return (
    <BlockingLayout username={user.username}>
      <section className={cx(ui.card, s.card, s.narrow)} aria-labelledby="setup-password">
        <h2 id="setup-password" className={s.title}>
          Choose a new password
        </h2>
        <Notice tone="warning" icon="key">
          An administrator reset your password. Choose a new one to continue.
        </Notice>
        <PasswordForm
          username={user.username}
          variant="forced"
          onChanged={() => void qc.invalidateQueries({ queryKey: ME_KEY })}
        />
      </section>
    </BlockingLayout>
  );
}

/** Mandatory MFA enrollment (design: MfaRequired). */
export function SetupMfaPage({ user }: { user: CurrentUser }) {
  const qc = useQueryClient();
  return (
    <BlockingLayout username={user.username}>
      <section className={cx(ui.card, s.card)} aria-labelledby="setup-mfa">
        <h2 id="setup-mfa" className={s.title}>
          Set up two-factor authentication
        </h2>
        <Notice tone="warning" icon="shield">
          Admins must use two-factor authentication. You can use whisker once this is done.
        </Notice>
        <MfaEnrollment onEnrolled={() => void qc.invalidateQueries({ queryKey: ME_KEY })} />
      </section>
    </BlockingLayout>
  );
}

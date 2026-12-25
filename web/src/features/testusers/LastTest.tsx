import { LoginTestChip } from "../logintests/LoginTestPanel.tsx";
import lt from "../logintests/logintests.module.css";
import { formatDateTime } from "../scans/format.ts";
import t from "../targets/targets.module.css";
import type { TestUserSummary } from "./format.ts";

/** How the last login test ended. With onOpen, it leads to its result. */
export function LastTest({ user, onOpen }: { user: TestUserSummary; onOpen?: () => void }) {
  const last = user.last_login_test;
  if (!last) return <LoginTestChip status={undefined} />;
  const text = `${last.by} · ${formatDateTime(last.at)}`;
  return (
    <div className={lt.last}>
      <LoginTestChip status={last.status} />
      {onOpen ? (
        <button
          type="button"
          className={t.linkButton}
          aria-label={`${text}: login test of ${user.name}`}
          onClick={onOpen}
        >
          {text}
        </button>
      ) : (
        <span className={lt.dim}>{text}</span>
      )}
    </div>
  );
}

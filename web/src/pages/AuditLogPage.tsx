import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { useState } from "react";

import { api } from "../api/client.ts";
import { Button, Chip, Notice } from "../components/ui.tsx";
import { AdminHeader } from "../features/users/AdminHeader.tsx";
import s from "../features/users/admin.module.css";
import { ACTION_LABELS, actionLabel, formatUtc } from "../features/users/format.ts";
import { useUsers } from "./UsersPage.tsx";

export const PAGE_SIZE = 50;

const RANGES = {
  "1d": { label: "Last 24 hours", ms: 86_400_000 },
  "7d": { label: "Last 7 days", ms: 7 * 86_400_000 },
  "30d": { label: "Last 30 days", ms: 30 * 86_400_000 },
  all: { label: "All time", ms: 0 },
} as const;
type Range = keyof typeof RANGES;

/** Audit log (design: AuditLog). Newest first, keyset pages of 50. */
export function AuditLogPage() {
  const users = useUsers();
  const [action, setAction] = useState("");
  const [userId, setUserId] = useState("");
  const [range, setRange] = useState<Range>("7d");
  // before_id of each page shown so far; the last entry is the current page.
  const [cursors, setCursors] = useState<(number | undefined)[]>([undefined]);
  // The range start is fixed when the filters change, so pages stay stable.
  const [rangeStart, setRangeStart] = useState(() => rangeFrom("7d"));

  const before = cursors[cursors.length - 1];
  const events = useQuery({
    queryKey: ["audit", action, userId, rangeStart, before],
    queryFn: async () => {
      const { data, response } = await api.GET("/api/v1/audit-events", {
        params: {
          query: {
            limit: PAGE_SIZE,
            ...(action ? { action } : {}),
            ...(userId ? { user_id: userId } : {}),
            ...(rangeStart ? { from: rangeStart } : {}),
            ...(before ? { before_id: before } : {}),
          },
        },
      });
      if (!data) throw new Error(`GET /audit-events failed: ${response.status}`);
      return data;
    },
    placeholderData: keepPreviousData,
  });

  function resetPaging() {
    setCursors([undefined]);
  }

  const page = cursors.length - 1;
  const rows = events.data?.events ?? [];
  const total = events.data?.total ?? 0;
  const first = rows.length ? page * PAGE_SIZE + 1 : 0;
  const last = page * PAGE_SIZE + rows.length;
  const next = events.data?.next_before_id;

  return (
    <>
      <AdminHeader />
      <div className={s.filters}>
        <select
          className={s.select}
          aria-label="Action"
          value={action}
          onChange={(e) => {
            setAction(e.target.value);
            resetPaging();
          }}
        >
          <option value="">Action: All</option>
          {Object.entries(ACTION_LABELS).map(([value, label]) => (
            <option key={value} value={value}>
              Action: {label}
            </option>
          ))}
        </select>
        <select
          className={s.select}
          aria-label="User"
          value={userId}
          onChange={(e) => {
            setUserId(e.target.value);
            resetPaging();
          }}
        >
          <option value="">User: All</option>
          {(users.data ?? []).map((u) => (
            <option key={u.id} value={u.id}>
              User: {u.username}
            </option>
          ))}
        </select>
        <select
          className={s.select}
          aria-label="Date"
          value={range}
          onChange={(e) => {
            const r = e.target.value as Range;
            setRange(r);
            setRangeStart(rangeFrom(r));
            resetPaging();
          }}
        >
          {Object.entries(RANGES).map(([value, r]) => (
            <option key={value} value={value}>
              Date: {r.label}
            </option>
          ))}
        </select>
      </div>
      {events.isError && (
        <Notice tone="error" icon="alert">
          The audit log could not be loaded. Reload the page to try again.
        </Notice>
      )}
      <div className={s.tableWrap}>
        <table className={s.table}>
          <thead>
            <tr>
              <th>Time (UTC)</th>
              <th>Actor</th>
              <th>Action</th>
              <th>Target user</th>
              <th>Outcome</th>
              <th>Client IP</th>
            </tr>
          </thead>
          <tbody>
            {rows.map((e) => (
              <tr key={e.id}>
                <td className={s.monoSmall}>{formatUtc(e.at)}</td>
                <td>
                  <span className={s.mono}>{e.actor?.username ?? "—"}</span>
                </td>
                <td>{actionLabel(e)}</td>
                <td>
                  <span className={s.mono}>{e.target?.username ?? "—"}</span>
                </td>
                <td>
                  {e.outcome === "success" ? (
                    <Chip tone="success" icon="check">
                      Success
                    </Chip>
                  ) : (
                    <Chip tone="danger" icon="cross">
                      Failed
                    </Chip>
                  )}
                </td>
                <td className={s.monoSmall}>{e.client_ip ?? "—"}</td>
              </tr>
            ))}
            {events.isSuccess && rows.length === 0 && (
              <tr>
                <td colSpan={6} className={s.empty}>
                  No events match these filters.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      <div className={s.pager}>
        <p className={s.footer} aria-live="polite">
          {rows.length
            ? `Showing ${first}–${last} of ${total} events`
            : `Showing 0 of ${total} events`}
        </p>
        <div className={s.pagerButtons}>
          <Button
            variant="secondary"
            className={s.pagerButton}
            disabled={page === 0}
            onClick={() => setCursors((c) => c.slice(0, -1))}
          >
            Previous
          </Button>
          <Button
            variant="secondary"
            className={s.pagerButton}
            disabled={next === undefined || last >= total}
            onClick={() => next !== undefined && setCursors((c) => [...c, next])}
          >
            Next
          </Button>
        </div>
      </div>
    </>
  );
}

function rangeFrom(r: Range): string | undefined {
  const ms = RANGES[r].ms;
  return ms ? new Date(Date.now() - ms).toISOString() : undefined;
}

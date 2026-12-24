import { useState, type ReactNode } from "react";

import { Icon, type IconName } from "../components/icons.tsx";
import { Button, Notice, SrOnly } from "../components/ui.tsx";
import p from "../features/projects/projects.module.css";
import { formatDateTime } from "../features/scans/format.ts";
import { ADDRESSES_PAGE, usePrivateAddresses } from "../features/targets/api.ts";
import {
  addressName,
  addressText,
  hostText,
  type PrivateAddress,
} from "../features/targets/format.ts";
import { Card, Person } from "../features/targets/parts.tsx";
import { DecisionDialog, type Decision } from "../features/targets/TargetDialogs.tsx";
import s from "../features/targets/targets.module.css";
import { AdminHeader } from "../features/users/AdminHeader.tsx";
import a from "../features/users/admin.module.css";

/** Private addresses of every project's targets, admins only (design: AdminAddresses). */
export function PrivateAddressesPage() {
  const [dialog, setDialog] = useState<{ decision: Decision; address: PrivateAddress } | null>(
    null,
  );
  // Each list has its own page; both on the first one share a request.
  const [pendingPage, setPendingPage] = useState(0);
  const [approvedPage, setApprovedPage] = useState(0);
  const pending = usePrivateAddresses(pendingPage);
  const approved = usePrivateAddresses(approvedPage);
  const decide = (decision: Decision, address: PrivateAddress) => setDialog({ decision, address });

  return (
    <>
      <AdminHeader />
      <p className={s.intro}>
        Black box scans cannot reach private addresses until an admin approves them, one address at
        a time. Cloud metadata and whisker's own addresses can never be approved, so they never
        appear here.
      </p>
      {(pending.isError || approved.isError) && (
        <Notice tone="error" icon="alert">
          The private addresses could not be loaded. Reload the page to try again.
        </Notice>
      )}
      {pending.data && (
        <List
          title="Waiting for approval"
          rows={pending.data.pending}
          total={pending.data.pending_total}
          page={pendingPage}
          onPage={setPendingPage}
          empty={{
            icon: "check",
            title: "No requests",
            text: "When a Manager saves a target that resolves to a private address, the request appears here.",
          }}
          head={
            <>
              <th scope="col">Target · project</th>
              <th scope="col">Host</th>
              <th scope="col">Address</th>
              <th scope="col">Asked by</th>
              <th scope="col">When</th>
              <th scope="col" className={s.right}>
                Decision
              </th>
            </>
          }
          row={(x) => (
            <>
              <td>
                <div className={s.target}>
                  <span className={s.code}>{x.target.name}</span>
                  <span className={p.sub}>{x.project.name}</span>
                </div>
              </td>
              <td>
                <span className={s.cut} title={hostText(x)}>
                  <bdi>{hostText(x)}</bdi>
                </span>
              </td>
              <td className={x.this_computer ? undefined : s.code}>{addressText(x)}</td>
              <td>
                <Person user={x.requested_by} />
              </td>
              <td>{formatDateTime(x.requested_at)}</td>
              <td>
                <div className={s.actions}>
                  <Button
                    variant="secondary"
                    className={s.smallButton}
                    aria-label={`Refuse ${addressName(x)}`}
                    onClick={() => decide("refuse", x)}
                  >
                    Refuse
                  </Button>
                  <Button
                    className={s.smallButton}
                    aria-label={`Approve ${addressName(x)}`}
                    onClick={() => decide("approve", x)}
                  >
                    Approve
                  </Button>
                </div>
              </td>
            </>
          )}
        />
      )}
      {approved.data && (
        <List
          title="Approved addresses"
          rows={approved.data.approved}
          total={approved.data.approved_total}
          page={approvedPage}
          onPage={setApprovedPage}
          empty={{
            icon: "lock",
            title: "No approved addresses",
            text: "Scans cannot reach any private address.",
          }}
          head={
            <>
              <th scope="col">Address</th>
              <th scope="col">Host</th>
              <th scope="col">Project · target</th>
              <th scope="col">Approved by</th>
              <th scope="col">When</th>
              <th scope="col">
                <SrOnly>Actions</SrOnly>
              </th>
            </>
          }
          row={(x) => (
            <>
              <td className={x.this_computer ? undefined : s.code}>{addressText(x)}</td>
              <td className={s.code}>{hostText(x)}</td>
              <td>
                {x.project.name} · {x.target.name}
              </td>
              <td>{x.decided_by && <Person user={x.decided_by} />}</td>
              <td>{x.decided_at && formatDateTime(x.decided_at)}</td>
              <td>
                <div className={s.actions}>
                  <Button
                    variant="secondary"
                    className={s.smallButton}
                    aria-label={`Revoke ${addressName(x)}`}
                    onClick={() => decide("revoke", x)}
                  >
                    Revoke
                  </Button>
                </div>
              </td>
            </>
          )}
        />
      )}
      {dialog && (
        <DecisionDialog
          decision={dialog.decision}
          address={dialog.address}
          onClose={() => setDialog(null)}
        />
      )}
    </>
  );
}

function List({
  title,
  rows,
  total,
  page,
  onPage,
  empty,
  head,
  row,
}: {
  title: string;
  rows: PrivateAddress[];
  total: number;
  page: number;
  onPage: (page: number) => void;
  empty: { icon: IconName; title: string; text: string };
  head: ReactNode;
  row: (a: PrivateAddress) => ReactNode;
}) {
  if (total === 0) {
    return (
      <Card title={title}>
        <div className={p.empty}>
          <span className={p.emptyIcon}>
            <Icon name={empty.icon} size={20} />
          </span>
          <span className={p.emptyTitle}>{empty.title}</span>
          <span className={p.emptyText}>{empty.text}</span>
        </div>
      </Card>
    );
  }
  const first = page * ADDRESSES_PAGE;
  return (
    <Card title={`${title} · ${total}`}>
      <div className={a.tableWrap}>
        <table className={a.table} aria-label={title}>
          <thead>
            <tr>{head}</tr>
          </thead>
          <tbody>
            {rows.map((x) => (
              <tr key={x.id}>{row(x)}</tr>
            ))}
          </tbody>
        </table>
      </div>
      {(total > ADDRESSES_PAGE || page > 0) && (
        <div className={a.pager}>
          <p className={a.footer} aria-live="polite">
            {rows.length > 0
              ? `Showing ${first + 1}–${first + rows.length} of ${total} · newest first`
              : `Showing 0 of ${total}`}
          </p>
          <div className={a.pagerButtons}>
            <Button
              variant="secondary"
              className={a.pagerButton}
              disabled={page === 0}
              onClick={() => onPage(page - 1)}
            >
              Previous
            </Button>
            <Button
              variant="secondary"
              className={a.pagerButton}
              disabled={first + rows.length >= total || rows.length === 0}
              onClick={() => onPage(page + 1)}
            >
              Next
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}

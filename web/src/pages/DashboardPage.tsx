import { Link } from "react-router";

import { Notice } from "../components/ui.tsx";
import { DashboardView } from "../features/dashboard/DashboardView.tsx";
import { usePrivateAddresses } from "../features/targets/api.ts";
import a from "../features/users/admin.module.css";
import type { CurrentUser } from "../session/session.ts";

/** Home page: the figures of every project the caller can see (design: Dashboard). */
export function DashboardPage({ me }: { me: CurrentUser }) {
  return (
    <>
      <div className={a.head}>
        <h1 className={a.title}>Dashboard</h1>
      </div>
      {me.global_role === "admin" && <AddressesWaiting />}
      <DashboardView project={null} />
    </>
  );
}

/** Private addresses that wait for an admin (design: AdminAddresses). */
function AddressesWaiting() {
  const n = usePrivateAddresses().data?.pending_total ?? 0;
  if (n === 0) return null;
  return (
    <Notice tone="warning" icon="lock">
      <strong>
        {n === 1 ? "1 private address waits" : `${n} private addresses wait`} for approval.
      </strong>{" "}
      <Link to="/users/private-addresses">Review in Users › Private addresses</Link>
    </Notice>
  );
}

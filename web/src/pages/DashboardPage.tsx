import { DashboardView } from "../features/dashboard/DashboardView.tsx";
import a from "../features/users/admin.module.css";

/** Home page: the figures of every project the caller can see (design: Dashboard). */
export function DashboardPage() {
  return (
    <>
      <div className={a.head}>
        <h1 className={a.title}>Dashboard</h1>
      </div>
      <DashboardView project={null} />
    </>
  );
}

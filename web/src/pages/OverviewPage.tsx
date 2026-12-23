import { DashboardView } from "../features/dashboard/DashboardView.tsx";
import { useProjectContext } from "../features/projects/ProjectLayout.tsx";

/** Overview tab: the Dashboard of one project (design: Dashboard, project Overview). */
export function OverviewPage() {
  const { project } = useProjectContext();
  return <DashboardView key={project.id} project={project} />;
}

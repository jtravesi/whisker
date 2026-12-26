import { Link } from "react-router";

import type { TestUserSummary } from "./format.ts";

/** "In use by scan #26 (running)", with its link. */
export function InUse({
  projectName,
  by,
}: {
  projectName: string;
  by: NonNullable<TestUserSummary["in_use_by"]>;
}) {
  return (
    <>
      In use by <Link to={`/projects/${projectName}/scans/${by.id}`}>scan #{by.number}</Link> (
      {by.status === "cancelled" ? "stopping" : by.status})
    </>
  );
}

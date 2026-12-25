import { MultiSelect } from "../../components/MultiSelect.tsx";
import type { components } from "../../api/schema.gen.ts";
import type { Project } from "../projects/format.ts";
import { ProjectOptions, Select } from "../projects/parts.tsx";
import a from "../users/admin.module.css";
import { SCAN_MODES, SCAN_STATUSES, type ScanFilters } from "./filters.ts";
import { MODE_LABELS, STATUS_LABELS } from "./format.ts";

const STATUS_OPTIONS = SCAN_STATUSES.map((value) => ({ value, label: STATUS_LABELS[value] }));
const MODE_OPTIONS = SCAN_MODES.map((value) => ({ value, label: MODE_LABELS[value] }));

/** Filters of the scan lists (design: Scans). */
export function ScanFilterBar({
  filters: f,
  projects,
  launchers,
  onChange,
}: {
  filters: ScanFilters;
  /** Adds the Project filter, for the page of all projects. */
  projects?: Project[];
  /** Undefined while they load. */
  launchers: components["schemas"]["UserRef"][] | undefined;
  onChange: (change: Partial<ScanFilters>) => void;
}) {
  return (
    <div className={a.filters}>
      {projects && (
        <Select
          label="Project"
          fieldClassName={a.filterField}
          small
          width={150}
          value={f.project ?? ""}
          // Who launched scans depends on the project.
          onChange={(e) => onChange({ project: e.target.value || null, launchedBy: null })}
        >
          <ProjectOptions projects={projects} />
        </Select>
      )}
      <MultiSelect
        label="Status"
        width={150}
        values={f.status}
        options={STATUS_OPTIONS}
        onChange={(status) => onChange({ status })}
      />
      <MultiSelect
        label="Mode"
        width={130}
        values={f.mode}
        options={MODE_OPTIONS}
        onChange={(mode) => onChange({ mode })}
      />
      <Select
        label="Launched by"
        fieldClassName={a.filterField}
        small
        width={140}
        value={f.launchedBy ?? ""}
        onChange={(e) => onChange({ launchedBy: e.target.value || null })}
      >
        <option value="">Anyone</option>
        {/* Always there, so that the filter shows and can be cleared: from a
            link, it can be someone who launched none of these scans. */}
        {f.launchedBy && !launchers?.some((u) => u.id === f.launchedBy) && (
          <option value={f.launchedBy}>{launchers ? "Unknown user" : "…"}</option>
        )}
        {launchers?.map((u) => (
          <option key={u.id} value={u.id}>
            {u.username}
          </option>
        ))}
      </Select>
    </div>
  );
}

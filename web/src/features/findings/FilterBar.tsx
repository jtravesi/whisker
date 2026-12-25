import { useEffect, useRef, useState } from "react";

import { Icon } from "../../components/icons.tsx";
import { MultiSelect } from "../../components/MultiSelect.tsx";
import { SrOnly } from "../../components/ui.tsx";
import type { Project } from "../projects/format.ts";
import { ProjectOptions, Select } from "../projects/parts.tsx";
import { MODE_LABELS, TOOLS, type Scan } from "../scans/format.ts";
import a from "../users/admin.module.css";
import {
  chooseStatus,
  cleanQuery,
  keysOf,
  MAX_CWES,
  MAX_FOUND_AS,
  MAX_QUERY,
  shownStatus,
  type Filters,
} from "./filters.ts";
import s from "./findings.module.css";
import {
  CATEGORY_LABELS,
  CVSS_LABELS,
  cweLabel,
  foundAsText,
  foundAsValue,
  OWASP_NAMES,
  SEVERITY_LABELS,
  STATUS_LABELS,
  type FoundAs,
} from "./format.ts";

const SEARCH_MS = 300;

/**
 * Search and filters of the findings list (design: Findings). Changes go to
 * onChange; a search waits until typing stops.
 */
export function FilterBar({
  filters: f,
  projects,
  scans,
  cwes,
  foundAs = [],
  onChange,
}: {
  filters: Filters;
  /** Adds the Project filter, for the page of all projects. */
  projects?: Project[];
  /** The scans to offer, newest first. */
  scans: Scan[];
  cwes: number[];
  /** Who found them, in a project with findings of its targets: adds Found as. */
  foundAs?: FoundAs[];
  onChange: (change: Partial<Filters>) => void;
}) {
  // A CWE from a link stays in the list when no vulnerability has it now.
  const allCwes = [...new Set([...cwes, ...f.cwe])].sort((x, y) => x - y);
  // The same for a name.
  const names = [...new Set([...foundAs.map(foundAsValue), ...f.foundAs])];
  return (
    <div className={s.filters}>
      <div className={s.filterRow}>
        <SearchBox value={f.q} onSearch={(q) => onChange({ q })} />
        <MultiSelect
          label="Severity"
          width={140}
          values={f.severity}
          options={optionsOf(SEVERITY_LABELS)}
          onChange={(severity) => onChange({ severity })}
        />
        <MultiSelect
          label="Status"
          width={170}
          values={shownStatus(f)}
          options={optionsOf(STATUS_LABELS)}
          onChange={(status) => onChange({ status: chooseStatus(f, status) })}
        />
        <MultiSelect
          label="Category"
          width={152}
          values={f.category}
          options={optionsOf(CATEGORY_LABELS)}
          onChange={(category) => onChange({ category })}
        />
      </div>
      <div className={s.filterRow}>
        {projects && (
          <Select
            label="Project"
            fieldClassName={a.filterField}
            small
            width={150}
            value={f.project ?? ""}
            // Scans belong to a project.
            onChange={(e) => onChange({ project: e.target.value || null, scan: null })}
          >
            <ProjectOptions projects={projects} />
          </Select>
        )}
        <MultiSelect
          label="Tool"
          width={190}
          values={f.tool}
          options={optionsOf(TOOL_LABELS)}
          onChange={(tool) => onChange({ tool })}
        />
        <MultiSelect
          label="Mode"
          width={140}
          values={f.mode}
          options={optionsOf(MODE_LABELS)}
          onChange={(mode) => onChange({ mode })}
        />
        {names.length > 0 && (
          <MultiSelect
            label="Found as"
            width={180}
            max={MAX_FOUND_AS}
            values={f.foundAs}
            options={names.map((value) => ({ value, label: foundAsText(value) }))}
            onChange={(chosen) => onChange({ foundAs: chosen })}
          />
        )}
        <MultiSelect
          label="CWE"
          width={130}
          max={MAX_CWES}
          values={f.cwe}
          options={allCwes.map((id) => ({ value: id, label: cweLabel(id) }))}
          onChange={(cwe) => onChange({ cwe })}
        />
        <MultiSelect
          label="OWASP"
          width={130}
          values={f.owasp}
          options={OWASP_OPTIONS}
          onChange={(owasp) => onChange({ owasp })}
        />
        <Select
          label="CVSS"
          fieldClassName={a.filterField}
          small
          width={100}
          value={f.cvss ?? ""}
          onChange={(e) => onChange({ cvss: (e.target.value || null) as Filters["cvss"] })}
        >
          <option value="">Any</option>
          {optionsOf(CVSS_LABELS).map((x) => (
            <option key={x.value} value={x.value}>
              {x.label}
            </option>
          ))}
        </Select>
        <Select
          label="Scan"
          fieldClassName={a.filterField}
          small
          width={90}
          disabled={projects !== undefined && f.project === null}
          value={f.scan ?? ""}
          onChange={(e) => onChange({ scan: e.target.value || null })}
        >
          <option value="">Any</option>
          {scans.map((x) => (
            <option key={x.id} value={x.id}>
              #{x.number}
            </option>
          ))}
        </Select>
        <label className={s.onlyNew}>
          <input
            type="checkbox"
            checked={f.isNew}
            onChange={(e) => onChange({ isNew: e.target.checked })}
          />
          New in latest scan
        </label>
      </div>
    </div>
  );
}

const TOOL_LABELS = Object.fromEntries(
  Object.entries(TOOLS).map(([id, t]) => [id, t.label]),
) as Record<keyof typeof TOOLS, string>;

const OWASP_OPTIONS = keysOf(OWASP_NAMES).map((code) => ({
  value: code,
  label: `${code} ${OWASP_NAMES[code]}`,
  short: code,
}));

/** One option per label, in their order. */
function optionsOf<K extends string>(labels: Record<K, string>) {
  return keysOf(labels).map((value) => ({ value, label: labels[value] }));
}

function SearchBox({ value, onSearch }: { value: string; onSearch: (q: string) => void }) {
  const [text, setText] = useState(value);
  // What this box last asked for: another value comes from outside (Clear
  // filters, the browser's Back) and replaces the text.
  const asked = useRef(value);
  const search = useRef(onSearch);
  useEffect(() => {
    search.current = onSearch;
  });
  useEffect(() => {
    if (value === asked.current) return;
    asked.current = value;
    setText(value);
  }, [value]);
  useEffect(() => {
    const t = setTimeout(() => {
      const q = cleanQuery(text);
      if (q === asked.current) return;
      asked.current = q;
      search.current(q);
    }, SEARCH_MS);
    return () => clearTimeout(t);
  }, [text]);
  return (
    <label className={a.search}>
      <Icon name="search" />
      <SrOnly>Search title, path, rule or CVE…</SrOnly>
      <input
        type="search"
        placeholder="Search title, path, rule or CVE…"
        maxLength={MAX_QUERY}
        value={text}
        onChange={(e) => setText(e.target.value)}
      />
    </label>
  );
}

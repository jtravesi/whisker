import { useEffect, useRef, useState } from "react";

import { Icon } from "../../components/icons.tsx";
import { SrOnly } from "../../components/ui.tsx";
import { isArchived, type Project } from "../projects/format.ts";
import { Select } from "../projects/parts.tsx";
import { TOOLS, type Scan } from "../scans/format.ts";
import a from "../users/admin.module.css";
import { cleanQuery, MAX_QUERY, shownStatus, type Filters } from "./filters.ts";
import s from "./findings.module.css";
import {
  CATEGORY_LABELS,
  CVSS_LABELS,
  cweLabel,
  OWASP_NAMES,
  SEVERITY_LABELS,
  STATUS_FILTER_LABELS,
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
  onChange,
}: {
  filters: Filters;
  /** Adds the Project filter, for the page of all projects. */
  projects?: Project[];
  /** The scans to offer, newest first. */
  scans: Scan[];
  cwes: number[];
  onChange: (change: Partial<Filters>) => void;
}) {
  // A CWE from a link stays selectable when no vulnerability has it now.
  const allCwes = f.cwe === null || cwes.includes(f.cwe) ? cwes : [f.cwe, ...cwes];
  return (
    <div className={s.filters}>
      <div className={s.filterRow}>
        <SearchBox value={f.q} onSearch={(q) => onChange({ q })} />
        <FilterSelect
          label="Severity"
          width={120}
          all="All"
          value={f.severity}
          options={SEVERITY_LABELS}
          onChange={(severity) => onChange({ severity })}
        />
        <Select
          label="Status"
          fieldClassName={s.filterField}
          small
          width={170}
          value={shownStatus(f)}
          onChange={(e) => onChange({ status: e.target.value as Filters["status"] })}
        >
          {Object.entries(STATUS_FILTER_LABELS).map(([status, label]) => (
            <option key={status} value={status}>
              {label}
            </option>
          ))}
        </Select>
        <FilterSelect
          label="Category"
          width={110}
          all="All"
          value={f.category}
          options={CATEGORY_LABELS}
          onChange={(category) => onChange({ category })}
        />
      </div>
      <div className={s.filterRow}>
        {projects && (
          <Select
            label="Project"
            fieldClassName={s.filterField}
            small
            width={150}
            value={f.project ?? ""}
            // Scans belong to a project.
            onChange={(e) => onChange({ project: e.target.value || null, scan: null })}
          >
            <option value="">All projects</option>
            {[...projects]
              .sort((x, y) => Number(isArchived(x)) - Number(isArchived(y)))
              .map((x) => (
                <option key={x.id} value={x.name}>
                  {x.name}
                  {isArchived(x) && " (archived)"}
                </option>
              ))}
          </Select>
        )}
        <FilterSelect
          label="Tool"
          width={190}
          all="All"
          value={f.tool}
          options={TOOL_LABELS}
          onChange={(tool) => onChange({ tool })}
        />
        <Select
          label="CWE"
          fieldClassName={s.filterField}
          small
          width={110}
          value={f.cwe ?? ""}
          onChange={(e) => onChange({ cwe: e.target.value ? Number(e.target.value) : null })}
        >
          <option value="">All</option>
          {allCwes.map((id) => (
            <option key={id} value={id}>
              {cweLabel(id)}
            </option>
          ))}
        </Select>
        <FilterSelect
          label="OWASP"
          width={130}
          all="All"
          value={f.owasp}
          options={OWASP_LABELS}
          onChange={(owasp) => onChange({ owasp })}
        />
        <FilterSelect
          label="CVSS"
          width={100}
          all="Any"
          value={f.cvss}
          options={CVSS_LABELS}
          onChange={(cvss) => onChange({ cvss })}
        />
        <Select
          label="Scan"
          fieldClassName={s.filterField}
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

const OWASP_LABELS = Object.fromEntries(
  Object.entries(OWASP_NAMES).map(([code, name]) => [code, `${code} ${name}`]),
) as typeof OWASP_NAMES;

/** A filter with one option per label, in their order. */
function FilterSelect<K extends string>({
  label,
  width,
  all,
  value,
  options,
  onChange,
}: {
  label: string;
  width: number;
  /** The option that does not filter. */
  all: string;
  value: K | null;
  options: Record<K, string>;
  onChange: (value: K | null) => void;
}) {
  return (
    <Select
      label={label}
      fieldClassName={s.filterField}
      small
      width={width}
      value={value ?? ""}
      onChange={(e) => onChange((e.target.value || null) as K | null)}
    >
      <option value="">{all}</option>
      {(Object.keys(options) as K[]).map((key) => (
        <option key={key} value={key}>
          {options[key]}
        </option>
      ))}
    </Select>
  );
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

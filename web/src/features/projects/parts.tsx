import { useId, useState, type ReactNode, type SelectHTMLAttributes } from "react";

import { Icon } from "../../components/icons.tsx";
import { Chip, cx } from "../../components/ui.tsx";
import { initials } from "../../session/session.ts";
import {
  isArchived,
  memberName,
  ROLE_LABELS,
  type EffectiveRole,
  type MemberUser,
  type Project,
} from "./format.ts";
import s from "./projects.module.css";

/** Role chips (iteration 1c tokens): Manager accent, Analyst success, Viewer neutral, Admin violet. */
export function RoleChip({ role }: { role: EffectiveRole }) {
  switch (role) {
    case "manager":
      return <Chip tone="accent">{ROLE_LABELS.manager}</Chip>;
    case "analyst":
      return <Chip tone="success">{ROLE_LABELS.analyst}</Chip>;
    case "viewer":
      return <Chip tone="neutral">{ROLE_LABELS.viewer}</Chip>;
    case "admin":
      return (
        <Chip tone="violet" icon="star">
          {ROLE_LABELS.admin}
        </Chip>
      );
  }
}

export function Avatar({ user, size }: { user: MemberUser; size: number }) {
  return (
    <span aria-hidden="true" className={s.avatar} style={{ width: size, height: size }}>
      {initials(user)}
    </span>
  );
}

/**
 * Labelled native select drawn as in the designs (custom chevron). The label
 * names the select through aria-labelledby, so the options' text is not part
 * of its accessible name.
 */
export function Select({
  label,
  fieldClassName,
  small = false,
  width,
  ...rest
}: SelectHTMLAttributes<HTMLSelectElement> & {
  label: ReactNode;
  fieldClassName?: string | undefined;
  small?: boolean;
  width?: number;
}) {
  const id = useId();
  return (
    <label className={fieldClassName}>
      <span id={`${id}-label`}>{label}</span>
      <span className={s.selectWrap} style={width ? { width } : undefined}>
        <select
          aria-labelledby={`${id}-label`}
          className={cx(s.select, small && s.selectSmall)}
          {...rest}
        />
        <span className={s.chevron}>
          <Icon name="chevronDown" />
        </span>
      </span>
    </label>
  );
}

/** The options of a Project filter: active projects first, both by name. */
export function ProjectOptions({ projects }: { projects: Project[] }) {
  return (
    <>
      <option value="">All projects</option>
      {[...projects]
        .sort((x, y) => Number(isArchived(x)) - Number(isArchived(y)))
        .map((x) => (
          <option key={x.id} value={x.name}>
            {x.name}
            {isArchived(x) && " (archived)"}
          </option>
        ))}
    </>
  );
}

export const MAX_RESULTS = 10;

/** "Showing 10 of N…" when the search found more than it shows. */
export function overflowLine(total: number): string | null {
  return total > MAX_RESULTS
    ? `Showing ${MAX_RESULTS} of ${total}. Type more to narrow the search.`
    : null;
}

/**
 * Searchable user field with a results list (designs: ProjectsStates First
 * Manager, ProjectMembers Add member). ARIA combobox: arrow keys move through
 * the results, Enter picks one, Esc closes the list.
 */
export function UserCombobox({
  label,
  placeholder,
  query,
  onQueryChange,
  selected,
  onSelect,
  results,
  footer,
  youId,
  children,
}: {
  label: ReactNode;
  placeholder?: string;
  query: string;
  onQueryChange: (q: string) => void;
  selected: MemberUser | null;
  onSelect: (u: MemberUser | null) => void;
  /** Results to list; undefined hides the list. */
  results: MemberUser[] | undefined;
  /** Line under the results ("4 of 4 matches…"). */
  footer?: string | null;
  /** The signed-in user, labelled "(you)". */
  youId?: string;
  /** Hints and states shown under the field. */
  children?: ReactNode;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const [active, setActive] = useState(0);
  const list = results ?? [];
  const showList = open && list.length > 0;
  const display = (u: MemberUser) => `${memberName(u)}${u.id === youId ? " (you)" : ""}`;
  const value = selected ? `${memberName(selected)} · ${selected.username}` : query;

  function pick(u: MemberUser) {
    onSelect(u);
    setOpen(false);
  }

  return (
    <div className={s.picker}>
      <label htmlFor={`${id}-input`} className={s.labelRow}>
        {label}
      </label>
      <div className={s.pickerBox}>
        {selected ? <Avatar user={selected} size={26} /> : <Icon name="search" />}
        <input
          id={`${id}-input`}
          role="combobox"
          aria-expanded={showList}
          aria-controls={`${id}-list`}
          aria-autocomplete="list"
          aria-activedescendant={showList ? `${id}-opt-${active}` : undefined}
          autoComplete="off"
          spellCheck={false}
          placeholder={placeholder}
          maxLength={64}
          value={value}
          onFocus={(e) => {
            // A picked user's label is replaced as a whole by typing.
            if (selected) e.target.select();
            setOpen(true);
          }}
          onBlur={() => setOpen(false)}
          onChange={(e) => {
            const next = e.target.value;
            let q = next;
            if (selected) {
              onSelect(null);
              // Typing after the label searches for what was typed; deleting
              // its last character clears it; anything else (the label was
              // selected and replaced) searches for the new text.
              if (next.startsWith(value)) q = next.slice(value.length);
              else if (next.length === value.length - 1 && value.startsWith(next)) q = "";
            }
            onQueryChange(q);
            setActive(0);
            setOpen(true);
          }}
          onKeyDown={(e) => {
            if (e.key === "ArrowDown" && list.length) {
              e.preventDefault();
              setOpen(true);
              setActive((a) => (a + 1) % list.length);
            } else if (e.key === "ArrowUp" && list.length) {
              e.preventDefault();
              setActive((a) => (a - 1 + list.length) % list.length);
            } else if (e.key === "Enter" && showList) {
              e.preventDefault();
              const u = list[active];
              if (u) pick(u);
            } else if (e.key === "Escape" && showList) {
              e.preventDefault();
              e.stopPropagation();
              setOpen(false);
            }
          }}
        />
      </div>
      {children}
      {showList && (
        <div id={`${id}-list`} role="listbox" aria-label="Matching users" className={s.listbox}>
          {list.map((u, i) => (
            <div
              key={u.id}
              id={`${id}-opt-${i}`}
              role="option"
              aria-selected={selected?.id === u.id}
              className={cx(s.option, i === active && s.optionActive)}
              // Keeps the focus in the input, so blur does not close the list first.
              onMouseDown={(e) => e.preventDefault()}
              onClick={() => pick(u)}
              onMouseEnter={() => setActive(i)}
            >
              <Avatar user={u} size={28} />
              <span className={s.person}>
                <span className={s.personName}>{display(u)}</span>
                <span className={s.username}>{u.username}</span>
              </span>
              {selected?.id === u.id && (
                <span className={s.optionCheck}>
                  <Icon name="check" />
                </span>
              )}
            </div>
          ))}
          {footer && <span className={s.matches}>{footer}</span>}
        </div>
      )}
    </div>
  );
}

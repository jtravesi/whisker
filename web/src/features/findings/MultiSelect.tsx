import { useEffect, useId, useLayoutEffect, useRef, useState, type KeyboardEvent } from "react";

import { Icon } from "../../components/icons.tsx";
import menu from "../../components/RowMenu.module.css";
import { cx } from "../../components/ui.tsx";
import p from "../projects/projects.module.css";
import f from "./findings.module.css";
import s from "./MultiSelect.module.css";

/** Room kept between an open list and the edge of the window. */
const EDGE = 16;

export interface Option<V> {
  value: V;
  label: string;
  /** Names it in the closed filter, instead of label. */
  short?: string;
}

/**
 * A filter that takes several values: a button that looks like Select and
 * opens a list of checkboxes, which stays open while they change. No value
 * is no filter (not drawn, see docs/ui/README.md).
 */
export function MultiSelect<V extends string | number>({
  label,
  width,
  values,
  options,
  max = Infinity,
  onChange,
}: {
  label: string;
  width: number;
  values: readonly V[];
  options: Option<V>[];
  /** The most values it takes. */
  max?: number;
  /** Gets the values in the order of the options. */
  onChange: (values: V[]) => void;
}) {
  const id = useId();
  const [open, setOpen] = useState(false);
  const wrap = useRef<HTMLDivElement>(null);
  const button = useRef<HTMLButtonElement>(null);
  const panel = useRef<HTMLDivElement>(null);

  useEffect(() => {
    if (!open) return;
    panel.current?.querySelector("input")?.focus({ preventScroll: true });
    const onKey = (e: globalThis.KeyboardEvent) => {
      if (e.key !== "Escape") return;
      setOpen(false);
      button.current?.focus();
    };
    const onClick = (e: MouseEvent) => {
      if (!wrap.current?.contains(e.target as Node)) setOpen(false);
    };
    document.addEventListener("keydown", onKey);
    document.addEventListener("mousedown", onClick);
    return () => {
      document.removeEventListener("keydown", onKey);
      document.removeEventListener("mousedown", onClick);
    };
  }, [open]);

  // Moves the list left when it would cross the window's right edge.
  useLayoutEffect(() => {
    const list = panel.current;
    if (!open || !list) return;
    list.style.left = "0";
    const over = list.getBoundingClientRect().right - (document.documentElement.clientWidth - EDGE);
    if (over > 0) list.style.left = `${-over}px`;
  }, [open, options.length]);

  // An option that is gone once unchecked must not take the focus with it.
  useEffect(() => {
    if (open && document.activeElement === document.body) panel.current?.focus();
  }, [open, options.length]);

  const onArrow = (e: KeyboardEvent) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[e.key];
    if (!step) return;
    e.preventDefault();
    const boxes = [
      ...(panel.current?.querySelectorAll<HTMLInputElement>("input:not(:disabled)") ?? []),
    ];
    const at = boxes.indexOf(document.activeElement as HTMLInputElement);
    boxes[Math.min(Math.max(at + step, 0), boxes.length - 1)]?.focus();
  };

  const chosen = options.filter((o) => values.includes(o.value));
  const full = chosen.length >= max;
  const toggle = (value: V) =>
    onChange(
      options.filter((o) => (o.value === value) !== values.includes(o.value)).map((o) => o.value),
    );

  return (
    <div
      ref={wrap}
      className={cx(f.filterField, s.wrap)}
      onBlur={(e) => {
        if (e.relatedTarget && !wrap.current?.contains(e.relatedTarget)) setOpen(false);
      }}
    >
      <span id={`${id}-label`}>{label}</span>
      <span className={p.selectWrap} style={{ width }}>
        <button
          ref={button}
          type="button"
          className={cx(p.select, p.selectSmall, s.button)}
          aria-labelledby={`${id}-label ${id}-value`}
          aria-expanded={open}
          onClick={() => setOpen((o) => !o)}
        >
          <Chosen id={`${id}-value`} names={chosen.map((o) => o.short ?? o.label)} />
        </button>
        <span className={p.chevron}>
          <Icon name="chevronDown" />
        </span>
        {open && (
          <div
            ref={panel}
            role="group"
            aria-labelledby={`${id}-label`}
            tabIndex={-1}
            className={cx(menu.menu, s.panel)}
            onKeyDown={onArrow}
          >
            <label className={cx(menu.item, s.item)}>
              <input type="checkbox" checked={chosen.length === 0} onChange={() => onChange([])} />
              All
            </label>
            <div className={cx(menu.sep, s.sep)} />
            {options.map((o) => {
              const checked = values.includes(o.value);
              return (
                <label key={o.value} className={cx(menu.item, s.item)}>
                  <input
                    type="checkbox"
                    checked={checked}
                    disabled={full && !checked}
                    onChange={() => toggle(o.value)}
                  />
                  {o.label}
                </label>
              );
            })}
            {full && <p className={s.note}>At most {max} at a time.</p>}
          </div>
        )}
      </span>
    </div>
  );
}

/** What is chosen: the names or, when several do not fit, how many. */
function Chosen({ id, names }: { id: string; names: string[] }) {
  const box = useRef<HTMLSpanElement>(null);
  const measure = useRef<HTMLSpanElement>(null);
  const [fits, setFits] = useState(true);
  const text = names.join(", ") || "All";
  useLayoutEffect(() => {
    setFits((measure.current?.offsetWidth ?? 0) <= (box.current?.clientWidth ?? 0));
  }, [text]);
  return (
    <span ref={box} className={s.chosen}>
      <span ref={measure} className={s.measure} aria-hidden="true">
        {text}
      </span>
      <span id={id}>{fits || names.length < 2 ? text : `${names.length} selected`}</span>
    </span>
  );
}
